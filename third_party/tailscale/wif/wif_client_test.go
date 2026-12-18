package wif

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestObtainProviderTokenWithInjectedHTTPClient(t *testing.T) {
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://token.actions.invalid/oidc")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "bearer-secret")

	var called atomic.Int32
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			called.Add(1)
			if got := r.Header.Get("Authorization"); got != "Bearer bearer-secret" {
				t.Errorf("Authorization = %q", got)
			}
			if got := r.URL.Query().Get("audience"); got != "api://tailscale" {
				t.Errorf("audience = %q", got)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"value":"jwt-from-injected-client"}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	tok, err := ObtainProviderTokenWithClient(context.Background(), "api://tailscale", hc)
	if err != nil {
		t.Fatalf("ObtainProviderTokenWithClient: %v", err)
	}
	if tok != "jwt-from-injected-client" {
		t.Fatalf("token = %q; want jwt-from-injected-client", tok)
	}
	if called.Load() != 1 {
		t.Fatalf("injected HTTPClient calls = %d; want 1", called.Load())
	}
}

func TestAzureLocalHTTPClientStripsProxy(t *testing.T) {
	proxyFunc := func(*http.Request) (*url.URL, error) {
		return url.Parse("http://proxy.invalid:8080")
	}
	origTr := &http.Transport{Proxy: proxyFunc}
	hc := &http.Client{Transport: origTr}

	got := azureLocalHTTPClientOrDefault(hc)
	tr, ok := got.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport = %T; want *http.Transport", got.Transport)
	}
	if tr.Proxy != nil {
		t.Fatalf("azureLocalHTTPClientOrDefault did not clear Transport.Proxy")
	}
	if !tr.DisableKeepAlives {
		t.Fatalf("azureLocalHTTPClientOrDefault did not set DisableKeepAlives on cloned transport")
	}
	if origTr.Proxy == nil {
		t.Fatalf("azureLocalHTTPClientOrDefault mutated caller Transport")
	}
	if origTr.DisableKeepAlives {
		t.Fatalf("azureLocalHTTPClientOrDefault mutated caller DisableKeepAlives")
	}
	if got.Timeout == 0 {
		t.Fatalf("expected non-zero default timeout")
	}
}

func TestAzureLocalHTTPClientNilAndTypedNilTransport(t *testing.T) {
	cases := []struct {
		name string
		hc   *http.Client
	}{
		{name: "nil-client", hc: nil},
		{name: "nil-transport", hc: &http.Client{}},
		{name: "typed-nil-transport", hc: &http.Client{Transport: (*http.Transport)(nil)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := azureLocalHTTPClientOrDefault(tc.hc)
			tr, ok := got.Transport.(*http.Transport)
			if !ok || tr == nil {
				t.Fatalf("Transport = %T (%v); want non-nil *http.Transport", got.Transport, got.Transport)
			}
			if tr.Proxy != nil {
				t.Fatalf("expected nil Proxy on IMDS transport")
			}
			if !tr.DisableKeepAlives {
				t.Fatalf("expected DisableKeepAlives=true on disposable IMDS transport")
			}
		})
	}
}
