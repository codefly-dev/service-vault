package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/codefly-dev/core/resources"
	"github.com/stretchr/testify/require"
)

// TestVaultRuntimeCandidateSafety qualifies the bytes built by Dockerfile.runtime
// before publishing. The ordinary suite continues to exercise the release pin.
func TestVaultRuntimeCandidateSafety(t *testing.T) {
	ref := os.Getenv("VAULT_CANDIDATE_IMAGE")
	if ref == "" {
		t.Skip("set VAULT_CANDIDATE_IMAGE to the local name@sha256 digest")
	}
	name, digest, ok := strings.Cut(ref, "@sha256:")
	require.True(t, ok, "candidate must be an immutable image reference")
	require.NotEmpty(t, name)
	bytes, err := hex.DecodeString(digest)
	require.NoError(t, err)
	require.Len(t, bytes, sha256.Size)
	release := image
	image = &resources.DockerImage{Name: name, Digest: "sha256:" + digest}
	t.Cleanup(func() { image = release })

	t.Run("DockerLifecycle", TestCreateToRunDocker)
	t.Run("RestartKeepsCiphertext", TestLocalVaultRestartKeepsCiphertext)
	t.Run("DurableRestart", TestDurableVaultSurvivesRestart)
	t.Run("ExistingInitialization", TestDurableVaultRefusesToInitializeOverAnInitRecord)
	t.Run("EncryptedRecoveryKey", TestDurableVaultEncryptsTheRecoveryKey)
}
