package auth

import (
	"errors"
	"fmt"

	"github.com/Automattic/vip/internal/keychain"
)

// credentialOp names what the Store was doing when the credential store failed.
type credentialOp string

const (
	credentialRead   credentialOp = "read VIP-CLI credentials from"
	credentialSave   credentialOp = "save VIP-CLI credentials to"
	credentialRemove credentialOp = "remove VIP-CLI credentials from"
)

// CredentialStoreError reports that the credential store refused an operation
// on a stored credential for a reason other than the credential being absent.
//
// On macOS over SSH the login keychain is locked for the session and cannot
// show an authorization prompt, so the security tool behind go-keyring exits
// with status 36 and the bare exec error says nothing about why. The Node CLI
// reports the same failures with KeychainError in src/lib/token.ts.
type CredentialStoreError struct {
	op  credentialOp
	Err error
}

func (e *CredentialStoreError) Error() string {
	remedy := fmt.Sprintf("run VIP-CLI from a local graphical session, unlock the keychain, or set %s to a Personal Access Token from %s", EnvironmentTokenName, TokenURL)
	if e.op == credentialRemove {
		remedy = "run VIP-CLI from a local graphical session, or unlock the keychain"
	}
	return fmt.Sprintf("unable to %s the system keychain: %v; if you are connected over SSH or another non-graphical session, the keychain may be locked or unable to show an authorization prompt; %s", e.op, e.Err, remedy)
}

func (e *CredentialStoreError) Unwrap() error { return e.Err }

// storeError explains a failed operation on the system keychain. It leaves nil
// alone so call sites can pass any backend result through, and leaves errors
// of the headless-Linux credential file alone because they name the problem.
func (s *Store) storeError(op credentialOp, err error) error {
	if _, isFile := s.K.Backend.(*keychain.FileBackend); err == nil || isFile {
		return err
	}
	return &CredentialStoreError{op: op, Err: err}
}

// CredentialRemovalError restates a failed read as the removal it prevented.
// Logout has to read the token to revoke it, and VIP_CLI_TOKEN, which a read
// error suggests, does not log anyone out.
func CredentialRemovalError(err error) error {
	var storeErr *CredentialStoreError
	if errors.As(err, &storeErr) {
		return &CredentialStoreError{op: credentialRemove, Err: storeErr.Err}
	}
	return err
}
