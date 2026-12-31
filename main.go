package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/robfig/cron/v3"
)

const version = "0.3.9"
const revision = "r18"
const runDir = "/tmp/run/qingdu"
const statusPath = runDir + "/status.json"

type webCounters struct {
	requests, blocked, observed atomic.Uint64
}

type gateway struct {
	running      map[string]bool
	historyDirty bool
	historyAt    time.Time
	once         map[string]time.Time
	history      eventHistory
	*webCounters
	health                                   map[string]*upstreamHealth
	policies                                 map[string]*policy
	config                                   *settings
	sites                                    map[webEndpoint]*webTable
	certs                                    map[string]*certificate
	routes                                   map[string]*routeGroup
	checks                                   map[string]*publicCheck
	dnsForwards                              map[string][]string
	ruleHooks                                map[string][]*ruleHook
	manualDNS, manualCert, manualTest        chan manualRequest
	manualChanged                            chan struct{}
	manualResults                            map[string]string
	changed, wanChanged, forceDNS, forceCert chan struct{}
	forceCheck                               chan struct{}
	published                                map[string]observation
	delayed                                  map[string]observation
	qbPending                                map[string]uint16
	spacePending                             map[string]*spaceReplacement
	mu                                       sync.Mutex
	notes                                    map[string]string
	traffic                                  map[string]string
	sampling                                 atomic.Bool
	cancel                                   context.CancelFunc
	wait                                     sync.WaitGroup
	scheduler                                *cron.Cron
}

func prepare(c *settings) (*gateway, error) {
	return prepareReload(c, nil)
}

func prepareReload(c *settings, previous *gateway) (*gateway, error) {
	g := &gateway{config: c, once: map[string]time.Time{}, sites: map[webEndpoint]*webTable{}, certs: map[string]*certificate{},
		webCounters: &webCounters{}, policies: map[string]*policy{},
		routes: map[string]*routeGroup{},
		checks: map[string]*publicCheck{}, forceCheck: make(chan struct{}, 1),
		notes: map[string]string{}, published: map[string]observation{},
		changed: make(chan struct{}, 1), wanChanged: make(chan struct{}, 1), forceDNS: make(chan struct{}, 1), forceCert: make(chan struct{}, 1)}
	if previous != nil {
		g.webCounters = previous.webCounters
		for name, p := range previous.policies {
			if maps.Equal(previous.config.byName[name], c.byName[name]) {
				g.policies[name] = p
			}
		}
	}
	if err := g.prepareWeb(); err != nil {
		g.retireWebTables()
		return nil, err
	}
	if previous != nil {
		for name, health := range g.health {
			if old := previous.health[name]; old != nil && old.host == health.host && maps.Equal(previous.config.byName[name], c.byName[name]) {
				health.ready.Store(old.ready.Load())
			}
		}
	}
	g.bindDNSForwards()
	for _, s := range c.all {
		if s[".type"] == "job" && (s["schedule"] == "@ddns" || s["schedule"] == "@cert" || s["schedule"] == "@stun" && s["action"] == "script") {
			if g.ruleHooks == nil {
				g.ruleHooks = make(map[string][]*ruleHook)
			}
			hook := &ruleHook{job: s, events: make(chan ruleEvent, 1)}
			g.ruleHooks[s["mapping"]] = append(g.ruleHooks[s["mapping"]], hook)
			g.note(s.id(), "等待事件 · "+s["schedule"])
		}
		if s[".type"] != "forward" && s[".type"] != "stun" {
			if s[".type"] == "job" && s["action"] == "check" {
				g.checks[s.id()] = &publicCheck{job: s, rule: c.byName[s["mapping"]]}
			}
			continue
		}
		family := c.routeFamily(s)
		group := g.routes[family]
		if group == nil {
			group = newRouteGroup(family, c)
			g.routes[family] = group
		}
		group.routes = append(group.routes, s)
		if s["rewrite_source"] == "1" && !group.rewriteSource {
			group.addSourceRewriteHook()
		}
		if s.usesWANLookup() && !group.bindSource {
			group.addBindingHooks()
		}
		if s["nat46"] == "1" && group.cross == nil {
			group.cross = translationFor(family)
		}
		if s["target"] == "web" && family == ipv6 {
			g.sites[webEndpoint{family, s.number("dest", 0)}].requireIPv6 = true
		}
		if name, _, _ := strings.Cut(s["lookup"], " | "); name != "" {
			if group.lookups == nil {
				group.lookups = make(map[string]interfaceStatus)
			}
			group.lookups[name] = interfaceStatus{}
			if s.direct6() && group.directWAN == "" {
				group.directWAN = c.wan6
				group.lookups[c.wan6] = interfaceStatus{}
				group.addDirect6Hooks()
			}
		}
	}
	// Translation hooks are optional and must follow the entire base list.
	for _, group := range g.routes {
		group.prepareForwardOptions()
		if group.cross != nil {
			group.addTranslationHooks()
		}
	}
	return g, nil
}
func (g *gateway) note(name, value string) { g.mu.Lock(); g.notes[name] = value; g.mu.Unlock() }
func (g *gateway) refreshRoutes() {
	for _, group := range g.routes {
		notify(group.refresh)
	}
}
func (g *gateway) mapping(name string) netip.AddrPort {
	group := g.routes[g.config.byName[name].get("family", ipv4)]
	if group == nil {
		return netip.AddrPort{}
	}
	group.mu.RLock()
	defer group.mu.RUnlock()
	return group.mappings[name]
}

// Keep only six recent outcomes in RAM. Slices published to the status writer
// are immutable so readers can marshal the snapshot after releasing the lock.
type eventHistory map[string][]string

func (h *eventHistory) add(name, message string) {
	if *h == nil {
		*h = make(eventHistory)
	}
	prev := (*h)[name]
	row := time.Now().Format("01-02 15:04:05") + " · " + message
	(*h)[name] = append([]string{row}, prev[:min(len(prev), 5)]...)
}

func (g *gateway) recordHook(s section, kind string, err error) {
	message := "已送达"
	if err != nil {
		message = err.Error()
	}
	g.remember(s.id(), kind+" · "+message)
}

func (g *gateway) status(msg string) []byte {
	g.mu.Lock()
	history := make(eventHistory)
	maps.Copy(history, g.history)
	notes := maps.Clone(g.notes)
	manual := maps.Clone(g.manualResults)
	var certActions map[string]string
	var tests map[string]string
	for name, value := range manual {
		if kind := g.config.byName[name][".type"]; kind == "job" || kind == "stun" {
			if tests == nil {
				tests = make(map[string]string)
			}
			tests[name] = value
			delete(manual, name)
		}
		if g.certs[name] != nil {
			if certActions == nil {
				certActions = make(map[string]string)
			}
			certActions[name] = value
			delete(manual, name)
		}
	}
	for name := range g.config.paused {
		notes[name] = "当前时段暂停"
	}
	traffic := g.traffic
	g.mu.Unlock()
	var summaries []string
	for _, family := range []string{ipv4, ipv6} {
		if group := g.routes[family]; group != nil {
			group.mu.RLock()
			maps.Copy(history, group.history)
			for name, note := range group.notes {
				if extra := notes[name]; extra != "" && group.mappings[name].IsValid() {
					note += " · " + extra
				}
				notes[name] = note
			}
			if group.status != "" {
				summaries = append(summaries, group.status)
			}
			group.mu.RUnlock()
		}
	}
	if len(summaries) > 0 {
		notes["firewall"] = strings.Join(summaries, " ｜ ")
	}
	for name, check := range g.checks {
		notes[name] = check.status()
	}
	for name, health := range g.health {
		if ready := health.ready.Load(); ready != nil {
			notes[name] += fmt.Sprintf(" · 健康上游 %d/%d", len(*ready), len(health.targets))
		} else {
			notes[name] += " · 等待健康检查"
		}
	}
	for name, sample := range traffic {
		notes[name] += " · " + sample
	}
	data, _ := json.Marshal(map[string]any{"version": version, "revision": revision, "edition": edition, "pid": os.Getpid(), "enabled": g.config.enabled, "error": msg, "rules": notes,
		"requests": g.requests.Load(), "blocked": g.blocked.Load(), "observed": g.observed.Load(), "dns_actions": manual, "cert_actions": certActions, "test_actions": tests, "history": history, "paused": g.config.paused})
	return data
}

// Only allow administrator-installed programs. LuCI selects a file, never a shell command.
func scriptCommand(ctx context.Context, dir, name string) (*exec.Cmd, error) {
	if !identifier.MatchString(name) {
		return nil, errors.New("脚本文件名无效")
	}
	path := dir + "/" + name
	stat, err := os.Lstat(path)
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm()&0022 != 0 || stat.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("脚本缺失或权限不符")
	}
	cmd := exec.CommandContext(ctx, path)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	return cmd, nil
}

func (g *gateway) execute(ctx context.Context, s section) error {
	result := "已触发"
	switch s["action"] {
	case "sync":
		g.refreshRoutes()
	case "ddns":
		notify(g.forceDNS)
	case "cert":
		notify(g.forceCert)
	case "check":
		return g.checks[s.id()].run(ctx)
	case "group":
		if err := g.runGroup(ctx, s); err != nil {
			return err
		}
		result = "任务组执行成功"
	case "backup":
		if err := backupConfig(s); err != nil {
			return err
		}
		result = "本地配置快照已保存"
	case "webhook":
		for tries := 0; ; tries++ {
			err := g.sendWebhook(ctx, s, g.mapping(s["mapping"]))
			g.recordHook(s, "定时", err)
			if err == nil {
				result = "Webhook 已送达"
				break
			}
			result = err.Error()
			if tries >= s.number("retries", 0) {
				return err
			}
			g.note(s.id(), time.Now().Format("01-02 15:04:05")+" · "+result+" · 等待重试")
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(s.retryDelay()):
			}
		}
	case "script":
		run, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		cmd, err := scriptCommand(run, "/etc/qingdu/jobs", s["script"])
		if err != nil {
			return err
		}
		for _, group := range g.routes {
			group.mu.RLock()
			for name, addr := range group.mappings {
				cmd.Env = append(cmd.Env, "STUN_"+name+"_IP="+addr.Addr().String(), fmt.Sprintf("STUN_%s_PORT=%d", name, addr.Port()))
			}
			group.mu.RUnlock()
		}
		if err = cmd.Run(); err != nil {
			return errors.New("脚本执行失败")
		} else {
			result = "执行成功"
		}
	}
	g.note(s.id(), time.Now().Format("01-02 15:04:05")+" · "+result)
	return nil
}

type updateState struct {
	initial   bool
	due       time.Time
	attempted netip.AddrPort
	failures  int
}

type updateBatch struct {
	forceDNS, wanChanged bool
	started              time.Time
	addresses            map[addressSource]addressResult
	interfaces           map[string]interfaceStatus
	leases               *dhcpv6Leases
	neighbors            map[string]map[string]addressResult
	resolved             map[string][]netip.Addr
}

// The same STUN event wakes every subscriber. Only a change to a rule's own
// mapping can interrupt its retry delay, even when other mappings are flapping.
func (g *gateway) runUpdate(ctx context.Context, s section, state updateState, batch *updateBatch) updateState {
	kind := s[".type"]
	if state.initial && !batch.forceDNS && time.Now().Before(state.due) {
		return state
	}
	var addr netip.AddrPort
	switch kind {
	case "stun":
		addr = g.mapping(s.id())
	case "ddns":
		addr = g.dnsEndpoint(s)
	case "job":
		addr = g.mapping(s["mapping"])
	}
	refresh := kind == "ddns" && (batch.forceDNS || (batch.wanChanged && s["source"] != "stun" && s["source"] != "stun_txt"))
	if refresh || addr != state.attempted {
		state.failures = 0
	}
	webhook := kind == "job" && s["action"] == "webhook"
	callback := kind == "ddns" && s["provider"] == "callback"
	if webhook && s.retriesExhausted(state.failures) {
		state.due = time.Now().Add(time.Hour)
		return state
	}
	if !refresh && addr == state.attempted && time.Now().Before(state.due) {
		return state
	}

	delay, retry := time.Hour, 10*time.Second
	var err error
	switch kind {
	case "job":
		if s["action"] == "script" {
			for _, h := range g.ruleHooks[s["mapping"]] {
				if h.job.id() == s.id() {
					event := ruleEvent{}
					if addr.IsValid() {
						event.value = addr.String()
					}
					h.publish(event)
				}
			}
			return updateState{due: time.Now().Add(delay), attempted: addr}
		}
		// Use the existing update timer so a delayed notification never blocks
		// qBittorrent or DNS. New mappings supersede pending deliveries.
		if delay := s.jobDelay(); delay > 0 && state.failures == 0 && addr.IsValid() && g.published[s.id()].mapped != addr {
			pending := g.delayed[s.id()]
			if pending.mapped != addr {
				if g.delayed == nil {
					g.delayed = make(map[string]observation)
				}
				pending = observation{mapped: addr, at: time.Now().Add(delay)}
				g.delayed[s.id()] = pending
			}
			if time.Now().Before(pending.at) {
				g.note(s.id(), "等待延时通知 · "+pending.at.Format("15:04:05"))
				return updateState{due: pending.at, attempted: addr}
			}
		}
		delete(g.delayed, s.id())
		if s["action"] == "mail" {
			retry = time.Minute
		} else {
			retry = s.retryDelay()
		}
		err = g.updateNotification(ctx, s, addr)
	case "stun":
		err = g.updateQB(ctx, s, addr)
	case "ddns":
		delay = time.Duration(s.number("interval", 300)) * time.Second
		retry = time.Minute
		if callback {
			retry = s.retryDelay()
		}
		err = g.updateDNS(ctx, s, addr, batch)
	}
	now := time.Now()
	due := now.Add(delay)
	failures := 0
	if err != nil {
		failures = state.failures + 1
		message := err.Error()
		if kind == "ddns" {
			g.remember(s.id(), "同步失败 · "+message)
		}
		if webhook {
			message = now.Format("01-02 15:04:05") + " · " + message
		}
		if (webhook || callback) && s.retriesExhausted(failures) {
			g.note(s.id(), message+" · 已达重试上限")
			if kind == "ddns" {
				// The next regular DNS check starts a new retry budget.
				failures = 0
			}
		} else {
			g.note(s.id(), message+" · 等待重试")
			due = now.Add(retry)
		}
	} else if kind == "ddns" && now.Before(batch.started.Add(delay)) {
		// Keep equal intervals together even when provider requests take different times.
		due = batch.started.Add(delay)
	}
	if kind == "ddns" && err == nil && s["force_interval"] != "" {
		force := g.published[s.id()].at.Add(time.Duration(s.number("force_interval", 86400)) * time.Second)
		if force.Before(due) {
			due = force
		}
	}
	return updateState{due: due, attempted: addr, failures: failures}
}

func (g *gateway) runUpdates(ctx context.Context, records []section) {
	states := make([]updateState, len(records))
	for i, s := range records {
		if delay := s.number("first_delay", 0); s[".type"] == "ddns" && delay > 0 && !g.published[s.id()].mapped.IsValid() {
			states[i] = updateState{initial: true, due: time.Now().Add(time.Duration(delay) * time.Second)}
			g.note(s.id(), fmt.Sprintf("等待首次检查 · %d 秒", delay))
		}
	}
	var batch updateBatch
	for {
		batch.started = time.Now()
		clear(batch.addresses)
		clear(batch.interfaces)
		clear(batch.neighbors)
		clear(batch.resolved)
		batch.leases = nil
		var next time.Time
		for i, s := range records {
			if ctx.Err() != nil {
				return
			}
			states[i] = g.runUpdate(ctx, s, states[i], &batch)
			if next.IsZero() || states[i].due.Before(next) {
				next = states[i].due
			}
		}
		batch.forceDNS, batch.wanChanged = false, false
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		case <-g.forceDNS:
			batch.forceDNS = true
		case request := <-g.manualDNS:
			g.runDNSRequest(ctx, request, records, states)
		case <-g.changed:
		case <-g.wanChanged:
			batch.wanChanged = true
		}
	}
}
func (g *gateway) runCerts(ctx context.Context) {
	tick := time.NewTicker(5 * time.Minute)
	defer tick.Stop()
	due := map[string]time.Time{}
	for {
		for name := range g.certs {
			if ctx.Err() != nil {
				return
			}
			if !time.Now().Before(due[name]) {
				due[name] = g.checkCert(ctx, name, false)
			}
		}
		select {
		case <-ctx.Done():
			return
		case req := <-g.manualCert:
			due[req.Name] = g.checkCert(ctx, req.Name, true)
		case <-tick.C:
		case <-g.forceCert:
			clear(due)
		}
	}
}
func (g *gateway) start() {
	ctx, cancel := context.WithCancel(context.Background())
	g.cancel = cancel
	for _, health := range g.health {
		g.wait.Go(func() { health.run(ctx) })
	}
	byFamily := make(map[string][]*publicCheck, len(g.routes))
	for _, check := range g.checks {
		family := g.config.routeFamily(check.rule)
		byFamily[family] = append(byFamily[family], check)
	}
	for family, group := range g.routes {
		group.setChecks(byFamily[family])
		group.start(g.changed)
	}
	if len(g.checks) > 0 {
		g.wait.Go(func() { g.runManualChecks(ctx) })
	}
	var records []section
	for _, s := range g.config.all {
		if g.manualTest == nil && (s[".type"] == "stun" || s[".type"] == "job") {
			g.manualTest = make(chan manualRequest, 1)
		}
		switch s[".type"] {
		case "stun":
			if s["endpoint"] != "" {
				records = append(records, s)
			}
		case "ddns":
			records = append(records, s)
		case "job":
			if s["schedule"] == "@manual" {
				g.note(s.id(), "等待手动执行")
			}
			if s["schedule"] == "@boot" || strings.HasPrefix(s["schedule"], "@once ") {
				g.scheduleOnce(ctx, s)
				continue
			}
			if s["schedule"] == "@manual" || s["schedule"] == "@ddns" || s["schedule"] == "@cert" {
				continue
			}
			if s["schedule"] == "@stun" {
				records = append(records, s)
				continue
			}
			if g.scheduler == nil {
				g.scheduler = cron.New(cron.WithChain(cron.SkipIfStillRunning(cron.DiscardLogger)))
			}
			g.scheduler.AddFunc(s["schedule"], func() { g.job(ctx, s) })
			g.note(s.id(), "等待调度 · "+s["schedule"])
		}
	}
	if g.scheduler != nil {
		g.scheduler.Start()
	}
	for _, hooks := range g.ruleHooks {
		for _, hook := range hooks {
			g.wait.Go(func() { g.runRuleHook(ctx, hook) })
		}
	}
	if slices.ContainsFunc(records, func(s section) bool { return s[".type"] == "ddns" }) {
		g.manualDNS = make(chan manualRequest, 1)
	}
	if len(g.certs) > 0 {
		g.manualCert = make(chan manualRequest, 1)
	}
	if g.manualDNS != nil || g.manualCert != nil || g.manualTest != nil {
		g.manualChanged = make(chan struct{}, 1)
		g.wait.Go(func() { g.serveManualRequests(ctx) })
		if g.manualTest != nil {
			g.wait.Go(func() { g.runTests(ctx) })
		}
	}
	if len(records) > 0 {
		g.wait.Go(func() { g.runUpdates(ctx, records) })
	}
	if len(g.certs) > 0 {
		g.wait.Go(func() { g.runCerts(ctx) })
	}
}
func (g *gateway) stop(next *gateway) {
	if g.cancel == nil {
		return
	}
	g.cancel()
	if g.scheduler != nil {
		<-g.scheduler.Stop().Done()
	}
	g.wait.Wait()
	g.saveHistory(true)
	if next != nil {
		for key, at := range g.once {
			name, schedule, _ := strings.Cut(key, "/")
			job := next.config.byName[name]
			if at.IsZero() || job[".type"] == "job" && job["schedule"] == schedule {
				next.once[key] = at
			}
		}
		next.historyAt = g.historyAt

		next.changed = g.changed
		for name, rows := range g.history {
			if maps.Equal(g.config.byName[name], next.config.byName[name]) {
				if next.history == nil {
					next.history = make(eventHistory)
				}
				next.history[name] = rows
			}
		}
		for name, hooks := range g.ruleHooks {
			if !maps.Equal(g.config.byName[name], next.config.byName[name]) {
				continue
			}
			for _, old := range hooks {
				for _, hook := range next.ruleHooks[name] {
					if maps.Equal(old.job, hook.job) {
						hook.latest, hook.delivered = old.delivered, old.delivered
						if old.latest != old.delivered {
							hook.publish(old.latest)
							hook.readyAt = old.readyAt
						}
						next.note(hook.job.id(), g.notes[old.job.id()])
					}
				}
			}
		}
		for name, c := range next.certs {
			if prev := g.certs[name]; prev != nil && maps.Equal(g.config.byName[name], next.config.byName[name]) {
				// Re-read after the retiring ACME worker has finished any atomic rename.
				if s := next.config.byName[name]; s["mode"] == "acme" {
					fresh := certificate{hosts: c.hosts}
					if fresh.load(s) == nil {
						c.pair.Store(fresh.pair.Load())
					}
				}
				c.deployed = prev.deployed
				c.baseline = prev.fingerprint()
				c.publishChange(next.ruleHooks[name])
			}
		}
		for name, pending := range g.spacePending {
			if maps.Equal(g.config.byName[name], next.config.byName[name]) {
				if next.spacePending == nil {
					next.spacePending = make(map[string]*spaceReplacement)
				}
				next.spacePending[name] = pending
			}
		}
		for name := range g.delayed {
			s := g.config.byName[name]
			if !maps.Equal(s, next.config.byName[name]) || !maps.Equal(g.config.byName[s["mapping"]], next.config.byName[s["mapping"]]) {
				delete(g.delayed, name)
			}
		}
		next.delayed = g.delayed
		for name, state := range g.published {
			s := g.config.byName[name]
			if next.config.dnsConflicts[name] == nil && maps.Equal(s, next.config.byName[name]) && maps.Equal(g.config.byName[s["mapping"]], next.config.byName[s["mapping"]]) {
				next.published[name] = state
			}
		}
	}
	var stopped sync.WaitGroup
	for family, group := range g.routes {
		if next != nil {
			other := next.routes[family]
			if other != nil && group.wan == other.wan && group.directWAN == other.directWAN && slices.EqualFunc(group.routes, other.routes, maps.Equal[section, section]) {
				next.routes[family] = group
				continue
			}
		}
		keepHooks := next != nil && next.routes[family] != nil && (group.cross == nil || next.routes[family].cross != nil)
		if keepHooks && (group.hasForwardOptions() || next.routes[family].hasForwardOptions()) {
			keepHooks = slices.Equal(group.hooks, next.routes[family].hooks)
		}
		if keepHooks && ((group.directWAN != "" && next.routes[family].directWAN == "") || (group.bindSource && !next.routes[family].bindSource) || (group.rewriteSource && !next.routes[family].rewriteSource)) {
			keepHooks = false
		}
		group.cancel()
		stopped.Go(func() {
			<-group.done
			var err error
			if keepHooks {
				err = group.syncRoutes(context.Background(), uplink{}, nil)
			} else {
				err = group.removeRoutes()
			}
			if err != nil {
				log.Printf("撤销 %s 映射失败: %v", group.family, err)
			}
		})
	}
	stopped.Wait()
}

// After a crash the configuration may have changed or already been removed.
// Recover the full inventory from the same definitions used to install it.
func cleanup() error {
	var result error
	for _, family := range []string{ipv4, ipv6} {
		group := newRouteGroup(family, &settings{})
		group.addPoolHooks("tcp")
		group.addPoolHooks("udp")
		group.addOffloadHook()
		group.addDirect6Hooks()
		group.addBindingHooks()
		group.addSourceRewriteHook()
		group.cross = translationFor(family)
		group.crossPools = map[string]bool{"cleanup": true}
		group.addTranslationHooks()
		if err := group.removeRoutes(); err != nil {
			result = errors.Join(result, fmt.Errorf("清理 %s 转发失败: %w", family, err))
		}
	}
	// Keep instance.lock on its original inode, even if another process is waiting.
	entries, err := os.ReadDir(runDir)
	if err != nil {
		return errors.Join(result, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		path := runDir + "/" + name
		switch {
		case entry.IsDir() && strings.HasPrefix(name, ".fw4-"):
			result = errors.Join(result, os.RemoveAll(path))
		case !entry.IsDir() && (path == statusPath || path == dnsSocket || path == accessLogPath || path == accessLogPath+".1" || strings.HasPrefix(name, ".qingdu-")):
			result = errors.Join(result, os.Remove(path))
		}
	}
	return result
}

func reload(live map[webEndpoint]*listener, previous *gateway) (*gateway, error) {
	c, err := loadSettings(false)
	if err != nil {
		return previous, err
	}
	c.applyWindows(time.Now())
	next, err := prepareReload(c, previous)
	if err != nil {
		return previous, err
	}
	if err = swapWeb(live, next); err != nil {
		next.retireWebTables()
		return previous, err
	}
	if previous.cancel == nil || !previous.config.enabled {
		next.loadHistory()
	}
	previous.stop(next)
	next.start()
	return next, nil
}
func main() {
	log.SetFlags(0)
	const usage = "用法: qingdu [check | redirects | cleanup | dns preview|sync 规则名 | cert renew 证书名 | test stun|webhook|job 规则名]。无参数时启动服务。"
	if len(os.Args) == 2 && (os.Args[1] == "help" || os.Args[1] == "-h" || os.Args[1] == "--help") {
		fmt.Println(usage)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "credential-rpc" {
		if err := secretRPC(os.Args[2:], os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "redirects" {
		rows, err := wanRedirects()
		if err != nil {
			log.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(rows); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "dns" || os.Args[1] == "cert" || os.Args[1] == "test") {
		if len(os.Args) != 4 || (manualRequest{Action: os.Args[2]}).command() != os.Args[1] {
			log.Fatal("用法: qingdu dns preview|sync 规则名、qingdu cert renew 证书名 或 qingdu test stun|webhook|job 规则名")
		}
		if err := submitManualRequest(os.Args[2], os.Args[3]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "check" {
		c, err := loadSettings(true)
		if err == nil {
			_, err = prepare(c)
		}
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("配置检查通过")
		return
	}
	cleaning := len(os.Args) == 2 && os.Args[1] == "cleanup"
	if len(os.Args) > 1 && !cleaning {
		log.Fatal(usage)
	}
	if err := os.MkdirAll(runDir, 0700); err != nil {
		log.Fatal(err)
	}
	// procd can spawn the replacement while its predecessor is still draining.
	// Keep the old owner responsible for its own sockets, status and nft cleanup.
	lock, err := os.OpenFile(runDir+"/instance.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		log.Fatal(err)
	}
	defer lock.Close()
	mode := syscall.LOCK_EX
	if cleaning {
		mode |= syscall.LOCK_NB
	}
	if err := syscall.Flock(int(lock.Fd()), mode); err != nil {
		if cleaning && err == syscall.EWOULDBLOCK {
			log.Fatal("轻渡仍在运行，请先停止服务")
		}
		log.Fatal(err)
	}
	if cleaning {
		if err := cleanup(); err != nil {
			log.Fatal(err)
		}
		return
	}
	os.Remove(statusPath)
	os.Remove(dnsSocket)
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGWINCH)
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	live := map[webEndpoint]*listener{}
	fwState, _ := os.Stat("/var/run/fw4.state")
	g, _ := prepare(&settings{})
	last, problem := "", ""
	reloadNeeded := true
	for {
		if reloadNeeded {
			var err error
			g, err = reload(live, g)
			problem = ""
			if err != nil {
				problem = err.Error()
				log.Print(problem)
			}
			reloadNeeded = false
		}
		data := g.status(problem)
		if string(data) != last {
			if err := atomicWrite(statusPath, data); err == nil {
				last = string(data)
			} else {
				log.Print(err)
			}
		}
		select {
		case sig := <-signals:
			switch sig {
			case syscall.SIGHUP:
				reloadNeeded = true
			case syscall.SIGUSR1:
				g.refreshRoutes()
				notify(g.wanChanged)
			case syscall.SIGUSR2:
				notify(g.forceCheck)
			case syscall.SIGWINCH:
				if g.sampling.CompareAndSwap(false, true) {
					g.wait.Go(g.sampleTraffic)
				}
			default:
				os.Remove(statusPath)
				var draining sync.WaitGroup
				for _, l := range live {
					draining.Go(l.close)
				}
				g.stop(nil)
				draining.Wait()
				return
			}
		case <-g.manualChanged:
			// Publish the pending state and result before the next LuCI poll.
		case now := <-tick.C:
			g.saveHistory(false)
			if g.config.windowChanged(now) {
				reloadNeeded = true
			}
			// A full restart drops the maps. Some builds also disable auto_includes.
			if len(g.routes) > 0 {
				current, _ := os.Stat("/var/run/fw4.state")
				if current != nil && (fwState == nil || !os.SameFile(fwState, current) || current.ModTime() != fwState.ModTime()) {
					g.refreshRoutes()
				}
				fwState = current
			}
		}
	}
}
