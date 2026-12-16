package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// fixtureSecret has the issued format (whsec_ plus 64 hex) but is not a real secret.
var fixtureSecret = "whsec_" + strings.Repeat("d0c5", 16)

// delivery builds a live Mainnet delivery whose body and context are signed with key.
func delivery(t *testing.T, key string, now time.Time) ([]byte, http.Header) {
	t.Helper()
	body := []byte(`{"id":"event-1","kind":"token_transfer","network":"pubnet"}`)
	digest := sha256.Sum256(body)
	ctx, err := json.Marshal(Context{Domain: "lumeus-delivery-context-v1", SubscriptionID: "fixture-sub", EventID: "event-1",
		Lane: "live", Network: "mainnet", Generation: "fixture-generation", BodySHA256: hex.EncodeToString(digest[:])})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(payload []byte) string {
		mac := hmac.New(sha256.New, []byte(key))
		fmt.Fprintf(mac, "%d.", now.Unix())
		mac.Write(payload)
		return fmt.Sprintf("t=%d,v1=%x", now.Unix(), mac.Sum(nil))
	}
	h := http.Header{}
	h.Set("X-Webhook-Signature", sign(body))
	h.Set("X-Webhook-Delivery-Context", base64.RawURLEncoding.EncodeToString(ctx))
	h.Set("X-Webhook-Context-Signature", sign(ctx))
	return body, h
}

func TestVerifyAcceptsGenuineDelivery(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	body, h := delivery(t, fixtureSecret, now)
	for _, secrets := range [][]string{{fixtureSecret}, {"whsec_" + strings.Repeat("01d5", 16), fixtureSecret}} {
		ctx, ev, err := Verify(body, h, secrets, now)
		if err != nil || ctx.Lane != "live" || ev.ID != "event-1" {
			t.Fatalf("secrets %d: got %v %+v %+v", len(secrets), err, ctx, ev)
		}
	}
}

// An empty, blank or malformed secret may be a key anyone can sign with, so
// Verify must refuse to run unless every secret has the issued format.
func TestVerifyRejectsMalformedSecretInput(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	genuineBody, genuine := delivery(t, fixtureSecret, now)
	for name, tc := range map[string]struct {
		key     string
		secrets []string
	}{
		"nil":              {"", nil},
		"empty":            {"", []string{}},
		"real and empty":   {"", []string{fixtureSecret, ""}},
		"only empty":       {"", []string{""}},
		"real and space":   {" ", []string{fixtureSecret, " "}},
		"real and newline": {"\n", []string{fixtureSecret, "\n"}},
		"nul":              {"\x00", []string{"\x00"}},
		"bare prefix":      {"whsec_", []string{fixtureSecret, "whsec_"}},
		"short":            {"whsec_abc", []string{fixtureSecret, "whsec_abc"}},
		"trailing newline": {fixtureSecret + "\n", []string{fixtureSecret + "\n"}},
		"uppercase hex":    {"whsec_" + strings.Repeat("D0C5", 16), []string{"whsec_" + strings.Repeat("D0C5", 16)}},
		"missing prefix":   {fixtureSecret[6:], []string{fixtureSecret[6:]}},
	} {
		forgedBody, forged := delivery(t, tc.key, now)
		if _, _, err := Verify(forgedBody, forged, tc.secrets, now); err == nil || err.Error() != "invalid_verifier_input" {
			t.Errorf("%s: forged delivery got %v, want invalid_verifier_input", name, err)
		}
		if _, _, err := Verify(genuineBody, genuine, tc.secrets, now); err == nil || err.Error() != "invalid_verifier_input" {
			t.Errorf("%s: genuine delivery got %v, want invalid_verifier_input", name, err)
		}
	}
	forgedBody, forged := delivery(t, "", now)
	if _, _, err := Verify(forgedBody, forged, []string{fixtureSecret}, now); err == nil || err.Error() != "invalid_webhook_signature" {
		t.Errorf("forgery under the empty key got %v, want invalid_webhook_signature", err)
	}
}
