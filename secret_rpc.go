package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
)

const secretsDir = "/etc/qingdu/secrets"

func secretRPC(args []string, input io.Reader, output io.Writer) error {
	response := json.NewEncoder(output)
	if len(args) == 1 && args[0] == "list" {
		return response.Encode(map[string]map[string]string{
			"store":  {"value": "", "kind": ""},
			"reveal": {"name": ""},
		})
	}
	if len(args) != 2 || args[0] != "call" {
		return errors.New("无效的凭据操作")
	}
	var request struct{ Name, Value, Kind string }
	if json.NewDecoder(io.LimitReader(input, 32<<10)).Decode(&request) != nil {
		return response.Encode(map[string]string{"error": "无法读取凭据请求"})
	}
	result, err := manageSecret(args[1], request.Name, request.Value, request.Kind)
	if err != nil {
		return response.Encode(map[string]string{"error": err.Error()})
	}
	return response.Encode(result)
}

func credentialValue(value, kind string) (string, error) {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\r\n", "\n"))
	if value == "" || len(value) > 4096 || strings.ContainsAny(value, "\r\x00") {
		return "", errors.New("请输入有效凭据，最多 4096 字节")
	}
	switch kind {
	case "":
		if strings.Contains(value, "\n") {
			return "", errors.New("请填写单行凭据")
		}
	case "basic_secret":
		if _, err := basicLogins(value); err != nil {
			return "", err
		}
	case "ech_secret":
		if _, err := parseECH(value); err != nil {
			return "", err
		}
	default:
		return "", errors.New("不支持此凭据类型")
	}
	return value, nil
}

func manageSecret(method, name, value, kind string) (map[string]string, error) {
	switch method {
	case "reveal":
		value, err := readSecret(name)
		if err != nil {
			return nil, err
		}
		return map[string]string{"value": value}, nil
	case "store":
		value, err := credentialValue(value, kind)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(secretsDir, 0700); err != nil {
			return nil, errors.New("无法打开凭据目录")
		}
		var random [16]byte
		rand.Read(random[:])
		name = "luci_" + hex.EncodeToString(random[:])
		file, err := os.OpenFile(secretsDir+"/"+name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return nil, errors.New("无法创建凭据文件")
		}
		_, err = io.WriteString(file, value)
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			os.Remove(file.Name())
			return nil, errors.New("无法保存凭据")
		}
		return map[string]string{"name": name}, nil
	default:
		return nil, errors.New("无效的凭据操作")
	}
}
