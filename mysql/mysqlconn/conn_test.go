package mysqlconn

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseConnConfig_SSLDataParams(t *testing.T) {
	t.Run("path only", func(t *testing.T) {
		cc, err := ParseConnConfig(false, map[string]string{"ssl_cert": "/etc/ssl/client.pem"})
		require.NoError(t, err)
		assert.Equal(t, "/etc/ssl/client.pem", cc.SSLCert)
		assert.Empty(t, cc.tmpFiles)
	})

	t.Run("inline data writes a temp file", func(t *testing.T) {
		cc, err := ParseConnConfig(false, map[string]string{"ssl_cert_data": "fake-pem-content"})
		require.NoError(t, err)
		require.Len(t, cc.tmpFiles, 1)

		content, err := os.ReadFile(cc.SSLCert)
		require.NoError(t, err)
		assert.Equal(t, "fake-pem-content", string(content))

		cc.Cleanup()
		_, err = os.Stat(cc.SSLCert)
		assert.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("path and data together are rejected", func(t *testing.T) {
		_, err := ParseConnConfig(false, map[string]string{
			"ssl_key":      "/etc/ssl/client-key.pem",
			"ssl_key_data": "fake-key-content",
		})
		require.ErrorContains(t, err, `"ssl_key" and "ssl_key_data" are mutually exclusive`)
	})

	t.Run("all three file params support inline data", func(t *testing.T) {
		cc, err := ParseConnConfig(false, map[string]string{
			"ssl_cert_data": "cert",
			"ssl_key_data":  "key",
			"ssl_ca_data":   "ca",
		})
		require.NoError(t, err)
		defer cc.Cleanup()

		for _, path := range []string{cc.SSLCert, cc.SSLKey, cc.SSLCA} {
			require.FileExists(t, path)
		}
		assert.Len(t, cc.tmpFiles, 3)
	})
}

func TestConnConfig_Args(t *testing.T) {
	tests := []struct {
		name string
		cc   ConnConfig
		want []string
	}{
		{"mariadb unset", ConnConfig{Username: "u", ExpectedFlavor: "mariadb"},
			[]string{"-h", "127.0.0.1", "-P", "3306", "-u", "u"}},
		{"mariadb disabled", ConnConfig{SSLMode: "disabled", ExpectedFlavor: "mariadb"},
			[]string{"-h", "127.0.0.1", "-P", "3306", "--skip-ssl"}},
		{"mariadb disabled places --skip-ssl after cert flags", ConnConfig{SSLMode: "disabled", SSLCA: "/ca.pem", SSLCert: "/c.pem", SSLKey: "/k.pem", ExpectedFlavor: "mariadb"},
			[]string{"-h", "127.0.0.1", "-P", "3306", "--ssl-cert=/c.pem", "--ssl-key=/k.pem", "--ssl-ca=/ca.pem", "--skip-ssl"}},
		{"mariadb preferred", ConnConfig{SSLMode: "preferred", ExpectedFlavor: "mariadb"},
			[]string{"-h", "127.0.0.1", "-P", "3306", "--ssl", "--skip-ssl-verify-server-cert"}},
		{"mariadb verify_identity uppercase with mTLS", ConnConfig{Username: "u", SSLMode: "VERIFY_IDENTITY", SSLCA: "/ca.pem", SSLCert: "/c.pem", SSLKey: "/k.pem", ExpectedFlavor: "mariadb"},
			[]string{"-h", "127.0.0.1", "-P", "3306", "-u", "u", "--ssl-cert=/c.pem", "--ssl-key=/k.pem", "--ssl-ca=/ca.pem", "--ssl", "--ssl-verify-server-cert"}},
		{"mariadb unsupported omits --ssl-mode", ConnConfig{SSLMode: "required", ExpectedFlavor: "mariadb"},
			[]string{"-h", "127.0.0.1", "-P", "3306"}},
		{"cloudsql preserves --ssl-mode", ConnConfig{Username: "root", SSLMode: "required", ExpectedFlavor: "mysql", SqlCloud: true, TrueHost: "p:r:i"},
			[]string{"-h", "127.0.0.1", "-P", "3306", "-u", "root", "--ssl-mode=required"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.cc.Host, tc.cc.Port = "127.0.0.1", "3306"
			assert.Equal(t, tc.want, tc.cc.Args())
		})
	}

	t.Run("mysql preserves all ssl_mode values", func(t *testing.T) {
		for _, flavor := range []string{"", "mysql"} {
			for _, mode := range []string{"disabled", "preferred", "required", "verify_ca", "verify_identity"} {
				cc := ConnConfig{Host: "127.0.0.1", Port: "3306", SSLMode: mode, ExpectedFlavor: flavor}
				require.NoError(t, cc.Validate())
				assert.Equal(t, []string{"-h", "127.0.0.1", "-P", "3306", "--ssl-mode=" + mode}, cc.Args())
			}
		}
	})

	t.Run("ArgsWithPassword keeps defaults-extra-file first", func(t *testing.T) {
		cc := ConnConfig{Host: "127.0.0.1", Port: "3306", SSLMode: "disabled", ExpectedFlavor: "mariadb"}
		assert.Equal(t, []string{"--defaults-extra-file=/tmp/pwd.cnf", "-h", "127.0.0.1", "-P", "3306", "--skip-ssl", "--batch"},
			cc.ArgsWithPassword("--defaults-extra-file=/tmp/pwd.cnf", "--batch"))
	})
}

func TestConnConfig_Validate(t *testing.T) {
	tests := []struct {
		name       string
		cc         ConnConfig
		wantErr    string
		notContain string
	}{
		{"mariadb unset", ConnConfig{ExpectedFlavor: "mariadb"}, "", ""},
		{"mariadb disabled mixed case", ConnConfig{ExpectedFlavor: "mariadb", SSLMode: "Disabled"}, "", ""},
		{"mariadb preferred", ConnConfig{ExpectedFlavor: "mariadb", SSLMode: "preferred"}, "", ""},
		{"mariadb verify_identity with CA", ConnConfig{ExpectedFlavor: "mariadb", SSLMode: "VERIFY_IDENTITY", SSLCA: "/ca.pem"}, "", ""},
		{"mariadb required rejected without suggesting preferred", ConnConfig{ExpectedFlavor: "mariadb", SSLMode: "required"}, "not supported for MariaDB", "preferred"},
		{"mariadb verify_ca rejected", ConnConfig{ExpectedFlavor: "mariadb", SSLMode: "verify_ca", SSLCA: "/ca.pem"}, "not supported for MariaDB", ""},
		{"mariadb verify_identity requires CA", ConnConfig{ExpectedFlavor: "mariadb", SSLMode: "verify_identity"}, "requires ssl_ca", ""},
		{"mariadb invalid lists only MariaDB modes", ConnConfig{ExpectedFlavor: "mariadb", SSLMode: "bogus"}, "for MariaDB", "required"},
		{"mysql required accepted", ConnConfig{ExpectedFlavor: "mysql", SSLMode: "required"}, "", ""},
		{"mysql verify_ca accepted", ConnConfig{ExpectedFlavor: "mysql", SSLMode: "verify_ca"}, "", ""},
		{"mysql invalid rejected", ConnConfig{ExpectedFlavor: "mysql", SSLMode: "bogus"}, "invalid ssl_mode", "for MariaDB"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cc.Validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
			if tc.notContain != "" {
				assert.NotContains(t, err.Error(), tc.notContain)
			}
		})
	}
}

func TestConnConfig_ValidationBoundaries(t *testing.T) {
	missingBin := filepath.Join(t.TempDir(), "no-such-client")
	cc, err := ParseConnConfig(false, map[string]string{"ssl_mode": "required"})
	require.NoError(t, err)
	cc.ClientBin = missingBin

	// CheckFlavor applies the explicit flavor without mutating unset ExpectedFlavor.
	err = cc.CheckFlavor(context.Background(), "mariadb")
	require.ErrorContains(t, err, "not supported for MariaDB")
	assert.NotContains(t, err.Error(), "preferred")
	assert.Empty(t, cc.ExpectedFlavor)

	// Ping enforces flavor validation before spawning ClientBin.
	cc.ExpectedFlavor = "mariadb"
	require.ErrorContains(t, cc.Ping(context.Background()), "not supported for MariaDB")
}
