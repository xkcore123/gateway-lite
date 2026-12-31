package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/robfig/cron/v3"
	"log"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

func validateSchedule(s section) error {
	raw := s["schedule"]
	if raw == "@manual" || raw == "@boot" {
		return nil
	}
	if at, ok := strings.CutPrefix(raw, "@once "); ok {
		if _, err := time.Parse(time.RFC3339, at); err != nil {
			return errors.New("一次性执行请用 @once 和带时区的 RFC3339 时间")
		}
		return nil
	}
	if _, err := cron.ParseStandard(raw); err != nil {
		return errors.New("Cron 表达式无效")
	}
	return nil
}

func (s section) jobDelay() time.Duration {
	return time.Duration(s.number("delay", 0)) * time.Second
}

func (g *gateway) scheduleOnce(ctx context.Context, s section) {
	key := s.id() + "/" + s["schedule"]
	// Retain the trigger time until execution starts. A zero time records
	// a consumed trigger for the rest of this process lifetime.
	g.mu.Lock()
	at, scheduled := g.once[key]
	if !scheduled {
		at = time.Now()
		if raw, ok := strings.CutPrefix(s["schedule"], "@once "); ok {
			at, _ = time.Parse(time.RFC3339, raw)
			if at.Before(time.Now()) {
				g.mu.Unlock()
				g.note(s.id(), "执行时间已过")
				return
			}
		}
		g.once[key] = at
	}
	g.mu.Unlock()
	if at.IsZero() {
		g.note(s.id(), "本次启动已触发")
		return
	}
	due := at.Add(s.jobDelay())
	g.note(s.id(), "等待执行 · "+due.Local().Format("01-02 15:04:05"))
	g.wait.Go(func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(due)):
		}
		g.runJob(ctx, s, 0, key)
	})
}

func (g *gateway) job(ctx context.Context, s section) error {
	return g.runJob(ctx, s, s.jobDelay(), "")
}

func (g *gateway) runJob(ctx context.Context, s section, delay time.Duration, onceKey string) error {
	g.mu.Lock()
	if g.running == nil {
		g.running = map[string]bool{}
	}
	name := s.id()
	if g.running[name] {
		g.mu.Unlock()
		return errors.New("任务正在运行")
	}
	g.running[name] = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.running, name); g.mu.Unlock() }()
	if delay > 0 {
		g.note(name, "等待延时执行")
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if onceKey != "" {
		g.mu.Lock()
		g.once[onceKey] = time.Time{}
		g.mu.Unlock()
	}
	err := g.execute(ctx, s)
	if err != nil {
		g.note(name, time.Now().Format("01-02 15:04:05")+" · "+err.Error())
	}
	return err
}
func (g *gateway) runGroup(ctx context.Context, s section) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	names := strings.Fields(s["tasks"])
	failed := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		if ctx.Err() != nil {
			break
		}
		run := func() {
			if err := g.job(ctx, g.config.byName[name]); err != nil {
				failed[i] = fmt.Errorf("%s · %w", name, err)
				if s["stop_error"] == "1" {
					cancel()
				}
			}
		}
		if s["parallel"] == "1" {
			wg.Go(run)
		} else {
			run()
		}
	}
	wg.Wait()
	if err := errors.Join(failed...); err != nil {
		return err
	}
	return ctx.Err()
}
func backupConfig(s section) error {
	const dir = "/etc/qingdu/backups/"
	data, err := os.ReadFile("/etc/config/qingdu")
	if err != nil {
		return err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	path := dir + s.id() + ".uci"
	old, _ := os.ReadFile(path)
	if digestHex(old) == digestHex(data) {
		return nil
	}
	return atomicWrite(path, data)
}

func (s section) inWindow(now time.Time) (bool, error) {
	start, end, _ := strings.Cut(s["active_hours"], "-")
	_, e1 := time.Parse("15:04", start)
	_, e2 := time.Parse("15:04", end)
	if e1 != nil || e2 != nil || len(start) != 5 || len(end) != 5 || start == end {
		return false, s.invalid("开放时段请填 HH:MM-HH:MM")
	}
	switch s[".type"] {
	case "site", "stun", "forward", "ddns":
	default:
		return false, s.invalid("此模块不支持开放时段")
	}
	current := now.Format("15:04")
	if start > end {
		return current >= start || current < end, nil
	}
	return current >= start && current < end, nil
}
func (c *settings) windowChanged(now time.Time) bool {
	for _, s := range c.windowRules {
		active, _ := s.inWindow(now)
		if active != c.windowOpen[s.id()] {
			return true
		}
	}
	return false
}

// The effective snapshot is derived again from UCI at the next transition.
// Never leave a consumer running after its endpoint has been withdrawn.
func (c *settings) applyWindows(now time.Time) {
	if len(c.windowRules) == 0 {
		return
	}
	c.paused = map[string]bool{}
	c.windowOpen = map[string]bool{}
	for _, s := range c.windowRules {
		active, _ := s.inWindow(now)
		c.windowOpen[s.id()] = active
		if !active {
			c.paused[s.id()] = true
		}
	}
	for {
		before := len(c.paused)
		listeners := map[webEndpoint]bool{}
		for _, s := range c.all {
			if s[".type"] == "site" && !s.webChild() && !c.paused[s.id()] {
				for _, ep := range s.webEndpoints() {
					listeners[ep] = true
				}
			}
		}
		for _, s := range c.all {
			if c.paused[s["mapping"]] || s["target"] == "web" && !listeners[webEndpoint{s.get("family", ipv4), s.number("dest", 0)}] {
				c.paused[s.id()] = true
			}
			if s["action"] == "group" {
				for _, name := range strings.Fields(s["tasks"]) {
					if c.paused[name] {
						c.paused[s.id()] = true
					}
				}
			}
		}
		if before == len(c.paused) {
			break
		}
	}
	// A paused child must not fall through to a less restricted parent.
	c.all = slices.DeleteFunc(c.all, func(s section) bool {
		if !c.paused[s.id()] || s.webChild() && !c.paused[s["mapping"]] {
			return false
		}
		delete(c.byName, s.id())
		return true
	})
}

const historyFile = "/etc/qingdu/history.json"

func (g *gateway) remember(name, detail string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.history.add(name, detail)
	g.historyDirty = true
}

type savedHistory struct {
	Config string
	Rows   []string
}

func historyKey(s section) string { data, _ := json.Marshal(s); return digestHex(data) }
func (g *gateway) loadHistory() {
	if !g.config.persistentHistory {
		return
	}
	data, err := os.ReadFile(historyFile)
	var saved map[string]savedHistory
	if err != nil || len(data) > 256<<10 || json.Unmarshal(data, &saved) != nil {
		return
	}
	g.history = eventHistory{}
	for name, item := range saved {
		if s := g.config.byName[name]; s != nil && historyKey(s) == item.Config && len(item.Rows) <= 6 {
			g.history[name] = item.Rows
		}
	}
}
func (g *gateway) saveHistory(force bool) {
	if !g.config.persistentHistory || !force && time.Since(g.historyAt) < 15*time.Minute {
		return
	}
	g.mu.Lock()
	if !g.historyDirty {
		g.mu.Unlock()
		return
	}
	rows := maps.Clone(g.history)
	g.historyDirty = false
	g.mu.Unlock()
	g.historyAt = time.Now()
	saved := map[string]savedHistory{}
	for name, list := range rows {
		saved[name] = savedHistory{historyKey(g.config.byName[name]), list}
	}
	data, err := json.Marshal(saved)
	if err == nil && len(data) <= 256<<10 {
		if err = os.MkdirAll("/etc/qingdu", 0700); err == nil {
			err = atomicWrite(historyFile, data)
		}
	} else {
		err = errors.New("历史大小超过 256 KiB")
	}
	if err != nil {
		log.Print("保存事件历史失败 · ", err)
		g.mu.Lock()
		g.historyDirty = true
		g.mu.Unlock()
	}
}
