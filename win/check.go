package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type Item struct {
	State  string `json:"state"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

func classifyTLS(host string, issuer string, err error) Item {
	if err != nil {
		var ua x509.UnknownAuthorityError
		var hn x509.HostnameError
		var ci x509.CertificateInvalidError
		if errors.As(err, &ci) && ci.Reason == x509.Expired {
			return Item{"warn", "Certificate dates do not match", "The certificate for " + host + " looks expired. Check that your computer's date and time are correct, then run this again."}
		}
		if errors.As(err, &ua) || errors.As(err, &hn) || errors.As(err, &ci) {
			return Item{"bad", "Fake certificate for " + host, "The network answered with a certificate that is not genuine. Someone may be reading your secure traffic."}
		}
		return Item{"na", "Could not reach " + host, "The secure connection did not complete, so nothing can be said about it."}
	}
	if host == "www.google.com" && !strings.Contains(issuer, "Google Trust Services") {
		return Item{"warn", "Secure traffic is being inspected", "Google's certificate was issued by “" + issuer + "” instead of Google. Antivirus or company software can do this. If you use neither, do not trust this computer's connection."}
	}
	return Item{"ok", "Genuine certificate for " + host, "Issued by " + issuer + "."}
}

func checkTLS(host string) Item {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 8 * time.Second}, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		return classifyTLS(host, "", err)
	}
	defer c.Close()
	iss := c.(*tls.Conn).ConnectionState().PeerCertificates[0].Issuer
	name := iss.CommonName
	if len(iss.Organization) > 0 {
		name = iss.Organization[0]
	}
	return classifyTLS(host, name, nil)
}

func checkPortal() Item {
	cl := http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := cl.Get("http://connectivitycheck.gstatic.com/generate_204")
	if err != nil {
		return Item{"na", "Sign-in page test did not finish", "The test page could not be reached."}
	}
	defer r.Body.Close()
	io.CopyN(io.Discard, r.Body, 1024)
	if r.StatusCode == 204 {
		return Item{"ok", "Web pages arrive unmodified", "No sign-in page is standing between you and the internet."}
	}
	return Item{"warn", "A sign-in page is intercepting web traffic", "Normal in hotels, airports and cafes. Fake access points use the same trick, so never enter an email, bank or Wi-Fi password there."}
}

func checkDNS() Item {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(ctx, "one.one.one.one")
	if err != nil {
		return Item{"na", "DNS test did not finish", "The name server did not answer."}
	}
	for _, ip := range ips {
		if ip == "1.1.1.1" || ip == "1.0.0.1" || strings.HasPrefix(ip, "2606:4700:4700::") {
			return Item{"ok", "Website names are answered truthfully", "A name with a known address came back correct."}
		}
	}
	return Item{"bad", "Website names are being redirected", "“one.one.one.one” should lead to 1.1.1.1 but this network answered " + strings.Join(ips, ", ") + "."}
}

func checkGateway() Item {
	wlanMu.Lock()
	defer wlanMu.Unlock()
	none := Item{"na", "Router address not checked", "You are not connected through Wi-Fi."}
	if e, _ := openWlan(); e != "" {
		return none
	}
	ifs, _ := interfaces()
	for i := range ifs {
		l := currentLink(&ifs[i].GUID)
		if l == nil || l.GW == "" {
			continue
		}
		if l.GWMac == "" {
			return Item{"na", "The router did not answer", "Its hardware address could not be read."}
		}
		if t := arpTwins(net.ParseIP(l.GW), l.GWMac); len(t) > 0 {
			return Item{"warn", "Another address is sharing the router's identity", strings.Join(t, ", ") + " and your router " + l.GW + " answer as the same device (" + l.GWMac + "). This happens when someone redirects traffic, and also with some routers that have two addresses."}
		}
		return Item{"ok", "Only your router answers as the router", l.GW + " is " + l.GWMac + "."}
	}
	return none
}

func connectionCheck() []Item {
	fs := []func() Item{checkPortal, func() Item { return checkTLS("www.google.com") }, func() Item { return checkTLS("one.one.one.one") }, checkDNS, checkGateway}
	out := make([]Item, len(fs))
	var wg sync.WaitGroup
	for i, f := range fs {
		wg.Add(1)
		go func() { defer wg.Done(); out[i] = f() }()
	}
	wg.Wait()
	return out
}
