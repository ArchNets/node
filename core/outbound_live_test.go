package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseCloudflareTraceExitIP(t *testing.T) {
	body := []byte("fl=45f104\nh=www.cloudflare.com\nip=203.0.113.9\nts=1700000000.1\n")
	assert.Equal(t, "203.0.113.9", parseCloudflareTraceExitIP(body))
	assert.Equal(t, "", parseCloudflareTraceExitIP([]byte("fl=1\nh=x\n")))
}

func TestParseJSONIPBody(t *testing.T) {
	assert.Equal(t, "203.0.113.7", parseJSONIPBody([]byte(`{"ip":"203.0.113.7"}`)))
	assert.Equal(t, "", parseJSONIPBody([]byte("")))
	assert.Equal(t, "", parseJSONIPBody([]byte("ok")))
	assert.Equal(t, "", parseJSONIPBody([]byte(`{"other":1}`)))
}

func TestClassifyOutboundTestHTTP(t *testing.T) {
	cases := []struct {
		code   int
		status string
		msg    string
	}{
		{204, "ok", ""},
		{200, "ok", ""},
		{301, "ok", ""},
		{403, "degraded", "challenge/captcha"},
		{429, "degraded", "challenge/captcha"},
		{451, "degraded", "geo-blocked or service error"},
		{502, "degraded", "geo-blocked or service error"},
		{404, "ok", ""},
	}
	for _, tc := range cases {
		status, msg := classifyOutboundTestHTTP(tc.code)
		assert.Equal(t, tc.status, status, "code %d", tc.code)
		assert.Equal(t, tc.msg, msg, "code %d", tc.code)
	}
}

func TestTestOutbound_NotPresent(t *testing.T) {
	c := &XrayCore{}
	outcome := c.TestOutbound(context.Background(), "missing", "https://www.gstatic.com/generate_204")
	assert.Equal(t, "not_present", outcome.Status)
	assert.Contains(t, outcome.Error, "not present")
}
