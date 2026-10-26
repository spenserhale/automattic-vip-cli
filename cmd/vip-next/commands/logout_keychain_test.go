package commands

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Automattic/vip/internal/auth"
	"github.com/Automattic/vip/internal/keychain"
	"github.com/Automattic/vip/internal/rechallenge"
)

// lockedLogoutBackend behaves like a macOS login keychain that is locked for
// an SSH session: missing items are reported missing, but reading, writing,
// or deleting anything fails the way go-keyring does there.
type lockedLogoutBackend struct{ items map[string]bool }

func (b *lockedLogoutBackend) Get(s, u string) (string, error) {
	if !b.items[s+"|"+u] {
		return "", keychain.ErrNotFound
	}
	return "", errors.New("exit status 36")
}

func (b *lockedLogoutBackend) Set(string, string, string) error {
	return errors.New("exit status 36")
}

func (b *lockedLogoutBackend) Delete(s, u string) error {
	if !b.items[s+"|"+u] {
		return keychain.ErrNotFound
	}
	return errors.New("exit status 36")
}

func TestLogoutCmdReportsLockedKeychainInsteadOfLoggingOut(t *testing.T) {
	t.Setenv("VIP_CLI_TOKEN", "")
	revoked := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		revoked = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	k := &keychain.Keychain{
		Backend:       &lockedLogoutBackend{items: map[string]bool{"vip-next-cli|vip-next-cli": true}},
		Service:       "vip-next-cli",
		LegacyService: "vip-go-cli",
	}

	out, err := runLogoutCmd(t, srv, k)

	var storeErr *auth.CredentialStoreError
	if !errors.As(err, &storeErr) {
		t.Fatalf("logout error = %v (%T), want *auth.CredentialStoreError", err, err)
	}
	if !strings.HasPrefix(err.Error(), "unable to remove VIP-CLI credentials from the system keychain: exit status 36;") {
		t.Errorf("logout error = %q", err.Error())
	}
	if strings.Contains(out, "You are now logged out.") {
		t.Errorf("logout claimed success: %q", out)
	}
	if revoked {
		t.Error("logout revoked a token it could not read")
	}
}

// unreadableLogoutBackend refuses to read a stored item but would delete it,
// as when the user denies the keychain prompt.
type unreadableLogoutBackend struct{ memBackendLogout }

func (b *unreadableLogoutBackend) Get(s, u string) (string, error) {
	if _, err := b.memBackendLogout.Get(s, u); err != nil {
		return "", err
	}
	return "", errors.New("exit status 128")
}

// A token that cannot be read cannot be revoked. Deleting it anyway would
// leave it valid on the server with no local copy.
func TestLogoutCmdKeepsTokenItCannotRead(t *testing.T) {
	t.Setenv("VIP_CLI_TOKEN", "")
	revoked := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		revoked = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	elevated := rechallenge.ServiceNameForHost(srv.URL)
	backend := &unreadableLogoutBackend{memBackendLogout{store: map[string]string{
		"vip-next-cli|vip-next-cli": "stored-token",
		elevated + "|" + elevated:   "cached-elevation",
	}}}
	k := &keychain.Keychain{Backend: backend, Service: "vip-next-cli", LegacyService: "vip-go-cli"}

	out, err := runLogoutCmd(t, srv, k)

	var storeErr *auth.CredentialStoreError
	if !errors.As(err, &storeErr) {
		t.Fatalf("logout error = %v (%T), want *auth.CredentialStoreError", err, err)
	}
	if !strings.HasPrefix(err.Error(), "unable to remove VIP-CLI credentials from the system keychain: exit status 128;") {
		t.Errorf("logout error = %q", err.Error())
	}
	// Setting the variable would not log the user out.
	if strings.Contains(err.Error(), "VIP_CLI_TOKEN") {
		t.Errorf("logout error suggests VIP_CLI_TOKEN: %q", err.Error())
	}
	if strings.Contains(out, "You are now logged out.") {
		t.Errorf("logout claimed success: %q", out)
	}
	if revoked {
		t.Error("logout revoked a token it could not read")
	}
	if got := backend.store["vip-next-cli|vip-next-cli"]; got != "stored-token" {
		t.Errorf("stored token = %q, want it left in place", got)
	}
	if got := backend.store[elevated+"|"+elevated]; got != "cached-elevation" {
		t.Errorf("cached elevation = %q, want it left in place", got)
	}
}

// undeletableLogoutBackend lets a stored item be read but not deleted.
type undeletableLogoutBackend struct{ memBackendLogout }

func (b *undeletableLogoutBackend) Delete(string, string) error {
	return errors.New("exit status 36")
}

func TestLogoutCmdReportsTokenItRevokedButCannotRemove(t *testing.T) {
	t.Setenv("VIP_CLI_TOKEN", "")
	revoked := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		revoked = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	k := &keychain.Keychain{
		Backend: &undeletableLogoutBackend{memBackendLogout{store: map[string]string{
			"vip-next-cli|vip-next-cli": "stored-token",
		}}},
		Service:       "vip-next-cli",
		LegacyService: "vip-go-cli",
	}

	out, err := runLogoutCmd(t, srv, k)

	var storeErr *auth.CredentialStoreError
	if !errors.As(err, &storeErr) {
		t.Fatalf("logout error = %v (%T), want *auth.CredentialStoreError", err, err)
	}
	if revoked != "Bearer stored-token" {
		t.Errorf("revoked %q, want the stored token", revoked)
	}
	if strings.Contains(out, "You are now logged out.") {
		t.Errorf("logout claimed success: %q", out)
	}
}
