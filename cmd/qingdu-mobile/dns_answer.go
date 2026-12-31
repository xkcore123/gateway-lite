package main

import (
	"errors"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

type dnsAnswer struct {
	ipv6 []netip.Addr
	txt  []string
}

func decodeAnswer(packet []byte, name string, kind dnsmessage.Type) (dnsAnswer, error) {
	var message dnsmessage.Message
	if err := message.Unpack(packet); err != nil {
		return dnsAnswer{}, err
	}
	if !message.Response || message.Truncated || message.OpCode != 0 || len(message.Questions) != 1 {
		return dnsAnswer{}, errors.New("DNS 应答不完整")
	}
	question := message.Questions[0]
	if question.Type != kind || question.Class != dnsmessage.ClassINET || !strings.EqualFold(question.Name.String(), name) {
		return dnsAnswer{}, errors.New("DNS 问题不匹配")
	}
	if message.RCode != dnsmessage.RCodeSuccess {
		return dnsAnswer{}, &net.DNSError{Err: message.RCode.String(), IsNotFound: message.RCode == dnsmessage.RCodeNameError}
	}
	// Ignore data for unrelated names, including additional-section records.
	aliases := make(map[string]string)
	for _, record := range message.Answers {
		if alias, ok := record.Body.(*dnsmessage.CNAMEResource); ok && record.Header.Class == dnsmessage.ClassINET {
			aliases[strings.ToLower(record.Header.Name.String())] = strings.ToLower(alias.CNAME.String())
		}
	}
	owner := strings.ToLower(name)
	for depth := 0; aliases[owner] != ""; depth++ {
		if depth >= 16 {
			return dnsAnswer{}, errors.New("CNAME 链过长")
		}
		owner = aliases[owner]
	}
	var answer dnsAnswer
	for _, record := range message.Answers {
		if record.Header.Type != kind || record.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(record.Header.Name.String(), owner) {
			continue
		}
		switch value := record.Body.(type) {
		case *dnsmessage.AAAAResource:
			answer.ipv6 = append(answer.ipv6, netip.AddrFrom16(value.AAAA))
		case *dnsmessage.TXTResource:
			answer.txt = append(answer.txt, strings.Join(value.TXT, ""))
		}
	}
	return answer, nil
}
