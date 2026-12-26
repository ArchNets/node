package core

import "testing"

func TestMTProtoBuildSecret(t *testing.T) {
	secret := mtprotoBuildSecret("00112233445566778899AABBCCDDEEFF", "Storage.GoogleAPIs.com.")
	const want = "ee00112233445566778899aabbccddeeff73746f726167652e676f6f676c65617069732e636f6d"
	if secret != want {
		t.Fatalf("mtprotoBuildSecret() = %q, want %q", secret, want)
	}

	if got := mtprotoBuildSecret("short", "storage.googleapis.com"); got != "" {
		t.Fatalf("expected empty secret for invalid key, got %q", got)
	}
	if got := mtprotoBuildSecret("00112233445566778899aabbccddeeff", ""); got != "" {
		t.Fatalf("expected empty secret for empty host, got %q", got)
	}
}

func TestMTProtoDeviceKey(t *testing.T) {
	cases := map[string]string{
		"198.51.100.10":  "198.51.100.0/24",
		"198.51.100.250": "198.51.100.0/24",
		"203.0.113.7":    "203.0.113.0/24",
		"127.0.0.1":      "loopback",
		"2001:db8::1":    "2001:db8::/64",
		"2001:db8::2":    "2001:db8::/64",
	}
	for ip, want := range cases {
		if got := mtprotoDeviceKey(ip); got != want {
			t.Errorf("mtprotoDeviceKey(%q) = %q, want %q", ip, got, want)
		}
	}
}
