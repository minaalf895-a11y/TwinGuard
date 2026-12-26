package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFakeCertificateIsReported(t *testing.T) {
	s := httptest.NewTLSServer(http.NotFoundHandler())
	defer s.Close()
	_, err := (&tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{ServerName: "www.google.com"}}).Dial("tcp", strings.TrimPrefix(s.URL, "https://"))
	if err == nil {
		t.Fatal("accepted a self-signed certificate")
	}
	if i := classifyTLS("www.google.com", "", err); i.State != "bad" {
		t.Fatalf("%v -> %+v", err, i)
	}
	if i := classifyTLS("www.google.com", "Kaspersky Lab", nil); i.State != "warn" {
		t.Fatal(i)
	}
	if i := classifyTLS("www.google.com", "Google Trust Services", nil); i.State != "ok" {
		t.Fatal(i)
	}
}
