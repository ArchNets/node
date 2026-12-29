package panel

import "testing"

func TestAppliedOutboundHashState(t *testing.T) {
	setPendingAppliedOutboundHash("pending-a")
	if got := AppliedOutboundHash(); got == "pending-a" {
		t.Fatal("pending hash must not be reported before MarkAppliedOutboundHash")
	}
	MarkAppliedOutboundHash()
	if got := AppliedOutboundHash(); got != "pending-a" {
		t.Fatalf("expected pending-a, got %q", got)
	}

	setPendingAppliedOutboundHash("pending-b")
	if got := AppliedOutboundHash(); got != "pending-a" {
		t.Fatalf("expected applied hash to stay pending-a until promoted, got %q", got)
	}
	MarkAppliedOutboundHash()
	if got := AppliedOutboundHash(); got != "pending-b" {
		t.Fatalf("expected pending-b, got %q", got)
	}
}
