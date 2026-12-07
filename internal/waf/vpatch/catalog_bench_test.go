package vpatch

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// benchBody runs one request with body through a handler holding the patches of cves.
func benchBody(b *testing.B, cves []string, ctype, body string) {
	d, err := Directives(true, cves...)
	if err != nil {
		b.Fatal(err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(d))
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tx := waf.NewTransaction()
		tx.ProcessURI("/x", "POST", "HTTP/1.1")
		tx.AddRequestHeader("Host", "a.example.com")
		if ctype != "" {
			tx.AddRequestHeader("Content-Type", ctype)
		}
		tx.ProcessRequestHeaders()
		_, _, _ = tx.WriteRequestBody([]byte(body))
		_, _ = tx.ProcessRequestBody()
		_ = tx.Close()
	}
}

// The cost of a patch handler on a body at the inspected limit (#4131 review):
// ordinary bodies, and bodies made to pass each rule's literal pre-check
// without matching ("adv").
//
//	go test -run '^$' -bench Catalog_RequestBody ./internal/waf/vpatch/
func BenchmarkCatalog_RequestBody(b *testing.B) {
	const n = 128 * 1024
	text := strings.Repeat("lorem ipsum (dolor) {sit} amet, = & > \" : \n", n/44)
	json := `{"a":[` + strings.Repeat(`{"k":"v (x) {y}","n":1},`, n/26) + `{}]}`
	parts := strings.Repeat("--XX\r\nContent-Disposition: form-data; name=\"field.name.x\"\r\n\r\nv\r\n", n/64)
	longHeader := "--XX\r\nContent-Disposition: form-data; " + strings.Repeat("a=b; ", n/5) + "\r\n\r\nv\r\n--XX--\r\n"
	form := strings.Repeat("user.name=a&", n/12)
	for _, h := range []struct {
		name string
		cves []string
	}{
		{"log4shell", []string{"CVE-2021-44228"}},
		{"shellshock", []string{"CVE-2014-6271"}},
		{"spring", []string{"CVE-2022-22965"}},
		{"all", CVEs()},
	} {
		for _, c := range []struct{ name, ctype, body string }{
			{"text", "text/plain", text},
			{"json", "application/json", json},
			{"parts", "multipart/form-data; boundary=XX", parts},
			{"longheader", "multipart/form-data; boundary=XX", longHeader},
			{"form", "application/x-www-form-urlencoded", form},
			{"advparts", "multipart/form-data; boundary=XX", strings.Repeat("--XX\r\nContent-Disposition: form-data; name=\"classy.x\"; a=b\r\n\r\nv () {\r\n", n/64)},
			{"advtext", "text/plain", strings.Repeat("x () { classy ", n/14)},
			{"advform", "application/x-www-form-urlencoded", strings.Repeat("classy.name.x=a () {&", n/22)},
			{"upload", "multipart/form-data; boundary=XX", "--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n" + text + "\r\n--XX--\r\n"},
		} {
			b.Run(h.name+"/"+c.name, func(b *testing.B) { benchBody(b, h.cves, c.ctype, c.body) })
		}
	}
}
