//go:build !coraza

package main

import "errors"

const edition = "轻量版"

func crsInspector() (inspector, error) {
	return nil, errors.New("当前安装包仅支持轻量引擎，CRS 需要 Coraza 版")
}
