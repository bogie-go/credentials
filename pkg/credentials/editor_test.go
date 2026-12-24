package credentials

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"
)

var secretKeyBaseHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func parseSecretKeyBase(t *testing.T, plaintext []byte) string {
	t.Helper()

	var doc map[string]any
	if err := yaml.Unmarshal(plaintext, &doc); err != nil {
		t.Fatalf("plaintext is not valid YAML: %v\n%s", err, plaintext)
	}

	raw, ok := doc["secret_key_base"]
	if !ok {
		t.Fatalf("secret_key_base missing from %q", plaintext)
	}
	secret, ok := raw.(string)
	if !ok {
		t.Fatalf("secret_key_base type = %T, want string", raw)
	}
	if !secretKeyBaseHex.MatchString(secret) {
		t.Fatalf("secret_key_base = %q, want 64 lowercase hex chars", secret)
	}
	if _, err := hex.DecodeString(secret); err != nil {
		t.Fatalf("secret_key_base is not hex: %v", err)
	}
	return secret
}

func TestLoadCreatesSecretKeyBaseWhenNeitherFileExists(t *testing.T) {
	dir := t.TempDir()
	editor := NewConfigEditor(dir, "credentials.yml.enc", "master.key", "")

	key, plaintext, err := editor.load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(key) != keyLength {
		t.Fatalf("generated key length = %d, want %d", len(key), keyLength)
	}

	secret := parseSecretKeyBase(t, plaintext)

	if !fileExists(editor.MasterKeyFile) {
		t.Fatal("master key was not created")
	}
	if !fileExists(editor.CredentialsFile) {
		t.Fatal("credentials file was not created")
	}

	shown, err := editor.Show()
	if err != nil {
		t.Fatalf("Show: %v", err)
	}
	if got := parseSecretKeyBase(t, shown); got != secret {
		t.Fatalf("saved secret_key_base = %q, want %q", got, secret)
	}
}

func TestLoadCreatesSecretKeyBaseWhenOnlyKeyExists(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	if _, err := GenerateMasterKey(keyPath); err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}

	editor := NewConfigEditor(dir, "credentials.yml.enc", "master.key", "")
	_, plaintext, err := editor.load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	parseSecretKeyBase(t, plaintext)

	if fileExists(editor.CredentialsFile) {
		t.Fatal("load wrote a credentials file before the editor saved one")
	}
}

func TestFreshCredentialsGetDistinctSecretKeyBases(t *testing.T) {
	secrets := make([]string, 0, 4)

	for i := 0; i < 2; i++ {
		dir := t.TempDir()
		editor := NewConfigEditor(dir, "credentials.yml.enc", "master.key", "")
		_, plaintext, err := editor.load()
		if err != nil {
			t.Fatalf("first-run load: %v", err)
		}
		secrets = append(secrets, parseSecretKeyBase(t, plaintext))
	}

	for i := 0; i < 2; i++ {
		dir := t.TempDir()
		if _, err := GenerateMasterKey(filepath.Join(dir, "master.key")); err != nil {
			t.Fatalf("GenerateMasterKey: %v", err)
		}
		editor := NewConfigEditor(dir, "credentials.yml.enc", "master.key", "")
		_, plaintext, err := editor.load()
		if err != nil {
			t.Fatalf("key-only load: %v", err)
		}
		secrets = append(secrets, parseSecretKeyBase(t, plaintext))
	}

	seen := make(map[string]struct{}, len(secrets))
	for _, secret := range secrets {
		if _, dup := seen[secret]; dup {
			t.Fatalf("two freshly created files shared secret_key_base %q", secret)
		}
		seen[secret] = struct{}{}
	}
}

func TestLoadLeavesExistingCredentialsUntouched(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	credsPath := filepath.Join(dir, "credentials.yml.enc")

	key, err := GenerateMasterKey(keyPath)
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}

	original := []byte("secret_key_base: already-set\napi_key: keep-me\n")
	editor := NewConfigEditor(dir, "credentials.yml.enc", "master.key", "")
	if err := editor.EncryptAndSave(original, hex.EncodeToString(key)); err != nil {
		t.Fatalf("EncryptAndSave: %v", err)
	}

	before, err := os.ReadFile(credsPath)
	if err != nil {
		t.Fatal(err)
	}

	_, plaintext, err := editor.load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !bytes.Equal(plaintext, original) {
		t.Fatalf("load changed existing plaintext:\n got %q\nwant %q", plaintext, original)
	}

	after, err := os.ReadFile(credsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("existing credentials file was rewritten")
	}

	shown, err := editor.Show()
	if err != nil {
		t.Fatalf("Show: %v", err)
	}
	if !bytes.Equal(shown, original) {
		t.Fatalf("Show changed existing plaintext:\n got %q\nwant %q", shown, original)
	}
}
