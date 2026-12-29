package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUploadFindingsStatusMapping(t *testing.T) {
	cases := []struct {
		code int
		body string
		want func(error) bool
	}{
		{200, `{"batch_id":"b","status":"accepted","counts":{"findings":2}}`, func(e error) bool { return e == nil }},
		{401, ``, func(e error) bool { return errors.Is(e, ErrUnauthorized) }},
		{413, ``, func(e error) bool { return errors.Is(e, ErrTooLarge) }},
		{429, ``, func(e error) bool { return errors.Is(e, ErrRateLimited) }},
		{422, `{"error":{"code":"validation_error","details":[{"field":"body.findings.0.fingerprint","message":"String should match pattern","type":"x"}]}}`,
			func(e error) bool {
				var r *RejectedError
				return errors.As(e, &r) && strings.Contains(e.Error(), "body.findings.0.fingerprint")
			}},
		{503, ``, func(e error) bool {
			var s *StatusError
			return errors.As(e, &s) && s.Code == 503
		}},
	}
	for _, tc := range cases {
		var gotBody, gotAuth, gotType string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/devices/findings" || r.Method != http.MethodPost {
				t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			}
			b, _ := io.ReadAll(r.Body)
			gotBody, gotAuth, gotType = string(b), r.Header.Get("Authorization"), r.Header.Get("Content-Type")
			w.WriteHeader(tc.code)
			_, _ = io.WriteString(w, tc.body)
		}))
		resp, err := New(srv.URL).UploadFindings(context.Background(), "tok", []byte(`{"x":1}`))
		srv.Close()
		if !tc.want(err) {
			t.Errorf("HTTP %d: unexpected error %v", tc.code, err)
		}
		if gotBody != `{"x":1}` || gotAuth != "Bearer tok" || gotType != "application/json" {
			t.Errorf("HTTP %d: request not sent as given: %q %q %q", tc.code, gotBody, gotAuth, gotType)
		}
		if tc.code == 200 && (resp.Status != "accepted" || resp.Counts.Findings != 2) {
			t.Errorf("response not decoded: %+v", resp)
		}
	}
}
