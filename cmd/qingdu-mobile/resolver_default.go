//go:build !android || !cgo

package main

import "net"

func systemResolver() *net.Resolver { return net.DefaultResolver }

func newDialer() *net.Dialer { return &net.Dialer{} }
