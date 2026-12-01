package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAccountLifecycleStateMatchesReminderThreshold(t *testing.T) {
	loc := time.FixedZone("test", 8*3600)
	expires := time.Date(2030, 11, 9, 0, 0, 0, 0, loc)
	days := 1
	threshold := expires.AddDate(0, 0, -days)
	for _, tc := range []struct {
		name string
		now  time.Time
		want string
	}{
		{"before lead window", threshold.Add(-time.Second), "active"},
		{"at lead window", threshold, "expiring"},
		{"after lead window", threshold.Add(time.Second), "expiring"},
		{"at expiry", expires, "expired"},
		{"after expiry", expires.Add(time.Second), "expired"},
	} {
		got, _ := accountLifecycleState(expires.Format(time.RFC3339), &days, tc.now, loc)
		if got != tc.want {
			t.Fatalf("%s: lifecycle=%q want %q", tc.name, got, tc.want)
		}
	}
}

func TestAccountReminderReservesDeliveryBeforeSend(t *testing.T) {
	b, fake := newTestTelegramBot(t)
	site := accountWorkflowSite(t, b.app, "reserve")
	now := time.Now().UTC().Truncate(time.Second)
	days := 0
	account, err := b.app.db.saveSiteAccount(site.ID, 0, SiteAccountInput{Username: "reserved", ExpiresAt: now.Add(-time.Hour).Format(time.RFC3339), ReminderDays: &days})
	if err != nil {
		t.Fatal(err)
	}
	for _, chatID := range []int64{101, 202} {
		ok, err := b.app.db.reserveAccountReminderDelivery(account.ID, account.ExpiresAt, days, chatID)
		if err != nil || !ok {
			t.Fatalf("reserve chat %d: ok=%v err=%v", chatID, ok, err)
		}
	}
	if err := b.deliverAccountReminders(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	if len(fake.messages) != 0 {
		t.Fatalf("reserved deliveries were resent: %d", len(fake.messages))
	}
}

func TestAccountReminderFailureCooldownSkipsRetry(t *testing.T) {
	previous := accountReminderFailureCooldown
	accountReminderFailureCooldown = time.Hour
	t.Cleanup(func() { accountReminderFailureCooldown = previous })

	b, _ := newTestTelegramBot(t)
	site := accountWorkflowSite(t, b.app, "cooldown")
	now := time.Now().UTC().Truncate(time.Second)
	days := 0
	account, err := b.app.db.saveSiteAccount(site.ID, 0, SiteAccountInput{Username: "cooldown-user", ExpiresAt: now.Add(-time.Hour).Format(time.RFC3339), ReminderDays: &days})
	if err != nil {
		t.Fatal(err)
	}
	var sendCalls int
	b.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		method := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if method == "sendMessage" {
			sendCalls++
			return nil, fmt.Errorf("telegram unavailable")
		}
		data, _ := json.Marshal(map[string]any{"ok": true, "result": map[string]any{}})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), Header: http.Header{}}, nil
	})}
	if err := b.deliverAccountReminders(context.Background(), now); err == nil {
		t.Fatal("expected delivery error")
	}
	if sendCalls != 2 {
		t.Fatalf("first pass sendCalls=%d want 2", sendCalls)
	}
	sendCalls = 0
	if err := b.deliverAccountReminders(context.Background(), now.Add(time.Minute)); err != nil {
		t.Fatalf("cooldown pass should not surface telegram errors: %v", err)
	}
	if sendCalls != 0 {
		t.Fatalf("cooldown did not suppress retries: sendCalls=%d", sendCalls)
	}
	var deliveries int
	if err := b.app.db.db.QueryRow(`SELECT COUNT(*) FROM account_reminder_deliveries WHERE account_id=?`, account.ID).Scan(&deliveries); err != nil || deliveries != 0 {
		t.Fatalf("failed sends left reservations: count=%d err=%v", deliveries, err)
	}
}
