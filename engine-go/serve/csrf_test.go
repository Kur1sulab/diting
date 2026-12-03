package serve

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func csrfRequest(t *testing.T, method, contentType, origin, fetchSite, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1:8788/api/jobs", strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if fetchSite != "" {
		req.Header.Set("Sec-Fetch-Site", fetchSite)
	}
	rec := httptest.NewRecorder()
	buildMux(newTestServer(t)).ServeHTTP(rec, req)
	return rec
}

func TestLoopbackBindPolicy(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8788", "[::1]:8788", "localhost:8788"} {
		if !isLoopbackBind(addr) {
			t.Errorf("%q should be accepted as a loopback bind", addr)
		}
	}
	for _, addr := range []string{"0.0.0.0:8788", ":8788", "192.0.2.1:8788", "not-an-address"} {
		if isLoopbackBind(addr) {
			t.Errorf("%q should require --allow-remote", addr)
		}
	}
}

func TestSameOriginPOSTAllowed(t *testing.T) {
	rec := csrfRequest(t, http.MethodPost, "application/json", "http://127.0.0.1:8788", "", `{"target":""}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("same-origin POST status = %d, want %d (handler validation)", rec.Code, http.StatusBadRequest)
	}
}

func TestCrossOriginPOSTRejected(t *testing.T) {
	rec := csrfRequest(t, http.MethodPost, "application/json", "https://attacker.example", "", `{"target":""}`)
	assertCSRFForbidden(t, rec)
}

func TestCrossOriginStateChangingMethodsRejected(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			rec := csrfRequest(t, method, "application/json", "https://attacker.example", "", `{"target":""}`)
			assertCSRFForbidden(t, rec)
		})
	}
}

func TestNoOriginJSONPOSTAllowed(t *testing.T) {
	rec := csrfRequest(t, http.MethodPost, "application/json; charset=utf-8", "", "", `{"target":""}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("no-origin JSON POST status = %d, want %d (handler validation)", rec.Code, http.StatusBadRequest)
	}
}

func TestCrossOriginFormPOSTRejected(t *testing.T) {
	rec := csrfRequest(t, http.MethodPost, "application/x-www-form-urlencoded", "https://attacker.example", "", "target=example.com")
	assertCSRFForbidden(t, rec)
}

func TestNoOriginFormPOSTRejected(t *testing.T) {
	rec := csrfRequest(t, http.MethodPost, "application/x-www-form-urlencoded", "", "", "target=example.com")
	assertCSRFForbidden(t, rec)
}

func TestCSRFOriginTuple(t *testing.T) {
	for _, tt := range []struct {
		name, requestURL, origin string
		want                     int
	}{
		{"different_host", "http://localhost:8788/api/jobs", "http://other.example:8788", 403},
		{"different_scheme", "http://localhost:8788/api/jobs", "https://localhost:8788", 403},
		{"different_port", "http://localhost:8788/api/jobs", "http://localhost:8789", 403},
		{"different_trailing_dot_host", "http://localhost.:8788/api/jobs", "http://localhost:8788", 403},
		{"matching_trailing_dot_host", "http://localhost.:8788/api/jobs", "http://localhost.:8788", 400},
		{"default_http_port", "http://LOCALHOST:80/api/jobs", "http://localhost", 400},
		{"default_https_port", "https://LOCALHOST:443/api/jobs", "https://localhost", 400},
		{"ipv6", "http://[0:0:0:0:0:0:0:1]:8788/api/jobs", "http://[::1]:8788", 400},
		{"opaque_origin", "http://localhost:8788/api/jobs", "null", 403},
		{"path_is_not_an_origin", "http://localhost:8788/api/jobs", "http://localhost:8788/", 403},
		{"query_is_not_an_origin", "http://localhost:8788/api/jobs", "http://localhost:8788?", 403},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tt.requestURL, strings.NewReader(`{"target":""}`))
			req.Header.Set("Origin", tt.origin)
			rec := httptest.NewRecorder()
			buildMux(newTestServer(t)).ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d; body = %q", rec.Code, tt.want, rec.Body.String())
			}
		})
	}
}

func TestCSRFFetchMetadata(t *testing.T) {
	for _, tt := range []struct {
		site string
		want int
	}{
		{"same-origin", 400},
		{"none", 400},
		{"same-site", 403},
		{"cross-site", 403},
		{"unknown", 403},
		{"", 403},
	} {
		t.Run(tt.site, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://localhost:8788/api/jobs", strings.NewReader(`{"target":""}`))
			req.Header.Set("Origin", "http://localhost:8788")
			req.Header.Set("Sec-Fetch-Site", tt.site)
			rec := httptest.NewRecorder()
			buildMux(newTestServer(t)).ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d; body = %q", rec.Code, tt.want, rec.Body.String())
			}
		})
	}
}

func TestCSRFAmbiguousContentTypeRejectedWithoutOrigin(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://localhost:8788/api/jobs", strings.NewReader(`{"target":""}`))
	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	buildMux(newTestServer(t)).ServeHTTP(rec, req)
	assertCSRFForbidden(t, rec)
}

func TestReadOnlyMethodsAreNotBlockedByCSRF(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		t.Run(method, func(t *testing.T) {
			rec := csrfRequest(t, method, "", "https://attacker.example", "cross-site", "")
			if rec.Code == http.StatusForbidden {
				t.Fatalf("read-only %s was blocked with 403", method)
			}
		})
	}
}

func assertCSRFForbidden(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body = %q", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	if strings.Contains(strings.TrimSpace(rec.Body.String()), "\n") {
		t.Fatalf("CSRF error must be one line: %q", rec.Body.String())
	}
	if !strings.Contains(strings.ToLower(rec.Body.String()), "origin") && !strings.Contains(strings.ToLower(rec.Body.String()), "cross") {
		t.Fatalf("CSRF error should be an English origin/cross-origin message: %q", rec.Body.String())
	}
}
