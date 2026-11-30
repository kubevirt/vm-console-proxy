package tlsconfig

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"k8s.io/client-go/util/cert"
	"sigs.k8s.io/yaml"

	"kubevirt.io/vm-console-proxy/api/v1"
	fakeAuth "kubevirt.io/vm-console-proxy/pkg/console/authConfig/fake"
	"kubevirt.io/vm-console-proxy/pkg/filewatch"
)

var _ = Describe("TlsConfig", func() {
	const (
		certHostName = "unittest.test"
	)

	var (
		testCiphersNames []string
		testCipherIds    []uint16

		testCurveIds []tls.CurveID

		configDir     string
		tlsConfigPath string

		certAndKeyDir string
		certPath      string
		keyPath       string

		fakeAuthConfig *fakeAuth.FakeReader
		testCertPool   *x509.CertPool

		configWatch Watch
	)

	BeforeEach(func() {
		testCiphersNames = []string{
			"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
			"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
			"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
			"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
			"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		}

		testCipherIds = []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		}

		testCurveIds = []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
			tls.CurveP521,
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
		}

		groupCodes := make([]uint16, len(testCurveIds))
		for i, curveID := range testCurveIds {
			groupCodes[i] = uint16(curveID)
		}

		tlsProfile := &v1.TlsProfile{
			Ciphers:       testCiphersNames,
			MinTLSVersion: v1.VersionTLS12,
			Groups:        groupCodes,
		}
		tlsProfileYaml, err := yaml.Marshal(tlsProfile)
		Expect(err).ToNot(HaveOccurred())

		tmpDir := GinkgoT().TempDir()
		configDir := filepath.Join(tmpDir, "test-config")
		Expect(os.MkdirAll(configDir, 0755)).To(Succeed())

		const tlsConfigName = "tls-profile.yaml"
		tlsConfigPath = filepath.Join(configDir, tlsConfigName)
		Expect(os.WriteFile(tlsConfigPath, tlsProfileYaml, 0666)).To(Succeed())

		certBytes, keyBytes, err := cert.GenerateSelfSignedCertKey(certHostName, nil, nil)
		Expect(err).ToNot(HaveOccurred())

		certAndKeyDir := filepath.Join(tmpDir, "test-cert-and-key")
		Expect(os.MkdirAll(certAndKeyDir, 0755)).To(Succeed())

		const certName = "vm-console-proxy.crt"
		certPath = filepath.Join(certAndKeyDir, certName)
		Expect(os.WriteFile(certPath, certBytes, 0666)).To(Succeed())

		const keyName = "vm-console-proxy.key"
		keyPath = filepath.Join(certAndKeyDir, keyName)
		Expect(os.WriteFile(keyPath, keyBytes, 0666)).To(Succeed())

		testCerts, err := cert.ParseCertsPEM([]byte(testCa))
		if err != nil {
			panic(fmt.Sprintf("failed to parse testCa: %v", err))
		}

		testCertPool = x509.NewCertPool()
		for _, crt := range testCerts {
			testCertPool.AddCert(crt)
		}

		fakeAuthConfig = &fakeAuth.FakeReader{
			GetClientCAFunc: func() (*x509.CertPool, error) {
				return testCertPool, nil
			},
			GetAllowedNamesFunc: func() ([]string, error) {
				return nil, nil
			},
		}

		configWatch = NewWatch(configDir, tlsConfigName, certAndKeyDir, certName, keyName, fakeAuthConfig)
	})

	It("should fail if config was not loaded", func() {
		_, err := configWatch.GetConfig()
		Expect(err).To(MatchError("tls profile not loaded"))
	})

	It("should load config from file", func() {
		configWatch.Reload()

		config, err := configWatch.GetConfig()
		Expect(err).ToNot(HaveOccurred())

		Expect(config.CipherSuites).To(ConsistOf(testCipherIds))
		Expect(config.MinVersion).To(Equal(uint16(tls.VersionTLS12)))
		Expect(config.CurvePreferences).To(Equal(testCurveIds))
	})

	It("should use default ciphers, if ciphers are not sepcified", func() {
		tlsConfig := &v1.TlsProfile{
			MinTLSVersion: v1.VersionTLS12,
		}
		tlsConfigYaml, err := yaml.Marshal(tlsConfig)
		Expect(err).ToNot(HaveOccurred())
		Expect(os.WriteFile(tlsConfigPath, tlsConfigYaml, 0666)).To(Succeed())

		configWatch.Reload()

		config, err := configWatch.GetConfig()
		Expect(err).ToNot(HaveOccurred())

		// Testing for nil specifically, because nil means default configuration.
		Expect(config.CipherSuites).To(BeNil())
		Expect(config.MinVersion).To(Equal(uint16(tls.VersionTLS12)))
	})

	It("should use default tls version, if MinTLSVersion is not specified", func() {
		tlsConfig := &v1.TlsProfile{
			Ciphers: testCiphersNames,
		}
		tlsConfigYaml, err := yaml.Marshal(tlsConfig)
		Expect(err).ToNot(HaveOccurred())
		Expect(os.WriteFile(tlsConfigPath, tlsConfigYaml, 0666)).To(Succeed())

		configWatch.Reload()

		config, err := configWatch.GetConfig()
		Expect(err).ToNot(HaveOccurred())

		Expect(config.CipherSuites).To(ConsistOf(testCipherIds))
		Expect(config.MinVersion).To(BeZero())
	})

	It("should use default curve preferences, if groups are not specified", func() {
		tlsConfig := &v1.TlsProfile{
			Ciphers:       testCiphersNames,
			MinTLSVersion: v1.VersionTLS12,
		}
		tlsConfigYaml, err := yaml.Marshal(tlsConfig)
		Expect(err).ToNot(HaveOccurred())
		Expect(os.WriteFile(tlsConfigPath, tlsConfigYaml, 0666)).To(Succeed())

		configWatch.Reload()

		config, err := configWatch.GetConfig()
		Expect(err).ToNot(HaveOccurred())

		Expect(config.CipherSuites).To(ConsistOf(testCipherIds))
		Expect(config.MinVersion).To(Equal(uint16(tls.VersionTLS12)))
		Expect(config.CurvePreferences).To(BeEmpty())
	})

	It("should use default config if file does not exist", func() {
		Expect(os.Remove(tlsConfigPath)).ToNot(HaveOccurred())
		configWatch.Reload()

		config, err := configWatch.GetConfig()
		Expect(err).ToNot(HaveOccurred())

		// Testing for nil specifically, because nil means default configuration.
		Expect(config.CipherSuites).To(BeNil())
		Expect(config.MinVersion).To(BeZero())
		Expect(config.CurvePreferences).To(BeEmpty())
	})

	It("should load certificate from file", func() {
		configWatch.Reload()

		config, err := configWatch.GetConfig()
		Expect(err).ToNot(HaveOccurred())

		Expect(config.Certificates).To(HaveLen(1))
		Expect(config.Certificates[0].Leaf.DNSNames).To(ConsistOf(certHostName))
	})

	Context("watching", func() {
		var (
			mockWatch *mockFileWatch
		)

		BeforeEach(func() {
			mockWatch = newMockFileWatch()
			Expect(configWatch.AddToFilewatch(mockWatch)).To(Succeed())

			configWatch.Reload()
		})

		It("should reload config on change", func() {
			originalConfig, err := configWatch.GetConfig()
			Expect(err).ToNot(HaveOccurred())

			tlsProfile := &v1.TlsProfile{
				Ciphers: []string{
					"TLS_AES_128_GCM_SHA256",
					"TLS_AES_256_GCM_SHA384",
					"TLS_CHACHA20_POLY1305_SHA256",
				},
				MinTLSVersion: v1.VersionTLS13,
				Groups:        []uint16{uint16(tls.CurveP384)},
			}
			tlsProfileYaml, err := yaml.Marshal(tlsProfile)
			Expect(err).ToNot(HaveOccurred())
			Expect(os.WriteFile(tlsConfigPath, tlsProfileYaml, 0666)).To(Succeed())

			mockWatch.Trigger(configDir)

			config, err := configWatch.GetConfig()
			Expect(err).ToNot(HaveOccurred())

			Expect(config.CipherSuites).ToNot(Equal(originalConfig.CipherSuites))
			Expect(config.MinVersion).ToNot(Equal(originalConfig.MinVersion))
			Expect(config.CurvePreferences).ToNot(Equal(originalConfig.CurvePreferences))

			Expect(config.CipherSuites).To(ConsistOf(
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_CHACHA20_POLY1305_SHA256,
			))
			Expect(config.MinVersion).To(Equal(uint16(tls.VersionTLS13)))
			Expect(config.CurvePreferences).To(ConsistOf(tls.CurveP384))
		})

		It("should fail if config is invalid", func() {
			Expect(os.WriteFile(tlsConfigPath, []byte("This is definitely not a valid YAML"), 0666)).To(Succeed())

			mockWatch.Trigger(configDir)

			_, err := configWatch.GetConfig()
			Expect(err).To(MatchError(ContainSubstring("error decoding tls config")))
		})

		It("should reload certificate on change", func() {
			const newDnsName = "new-name.test"
			certBytes, keyBytes, err := cert.GenerateSelfSignedCertKey(newDnsName, nil, nil)
			Expect(err).ToNot(HaveOccurred())

			Expect(os.WriteFile(certPath, certBytes, 0666)).To(Succeed())
			Expect(os.WriteFile(keyPath, keyBytes, 0666)).To(Succeed())

			mockWatch.Trigger(certAndKeyDir)

			config, err := configWatch.GetConfig()
			Expect(err).ToNot(HaveOccurred())
			Expect(config.Certificates).To(HaveLen(1))
			Expect(config.Certificates[0].Leaf.DNSNames).To(ConsistOf(newDnsName))
		})

		It("should fail if certificate is invalid", func() {
			Expect(os.WriteFile(certPath, []byte("This is invalid certificate file"), 0666)).To(Succeed())

			mockWatch.Trigger(certAndKeyDir)

			_, err := configWatch.GetConfig()
			Expect(err).To(MatchError(ContainSubstring("failed to load certificate")))
		})

		It("should use default if file is deleted", func() {
			Expect(os.Remove(tlsConfigPath)).ToNot(HaveOccurred())

			mockWatch.Trigger(configDir)

			config, err := configWatch.GetConfig()
			Expect(err).ToNot(HaveOccurred())
			Expect(config.CipherSuites).To(BeEmpty())
			Expect(config.MinVersion).To(BeZero())
			Expect(config.CurvePreferences).To(BeEmpty())
		})
	})

	It("should read client CA from auth config", func() {
		configWatch.Reload()

		config, err := configWatch.GetConfig()
		Expect(err).ToNot(HaveOccurred())

		Expect(config.ClientCAs.Equal(testCertPool)).To(BeTrue())
	})

	It("if should fail if client CA is not in auth config", func() {
		fakeAuthConfig.GetClientCAFunc = func() (*x509.CertPool, error) {
			return nil, fmt.Errorf("error getting client CA")
		}

		configWatch.Reload()

		_, err := configWatch.GetConfig()
		Expect(err).To(MatchError("error getting client CA"))
	})

	It("should fail if getting allowed names fails", func() {
		fakeAuthConfig.GetAllowedNamesFunc = func() ([]string, error) {
			return nil, fmt.Errorf("error getting allowed names")
		}

		configWatch.Reload()

		_, err := configWatch.GetConfig()
		Expect(err).To(MatchError("error getting allowed names"))
	})

	It("should not set VerifyPeerCertificate if allowed names are empty", func() {
		fakeAuthConfig.GetAllowedNamesFunc = func() ([]string, error) {
			return nil, nil
		}

		configWatch.Reload()

		config, err := configWatch.GetConfig()
		Expect(err).ToNot(HaveOccurred())
		Expect(config.VerifyPeerCertificate).To(BeNil())
	})

	It("should allow a client certificate whose common name is in the allowed names", func() {
		fakeAuthConfig.GetAllowedNamesFunc = func() ([]string, error) {
			return []string{"allowed-name"}, nil
		}

		configWatch.Reload()

		config, err := configWatch.GetConfig()
		Expect(err).ToNot(HaveOccurred())
		Expect(config.VerifyPeerCertificate).ToNot(BeNil())

		leaf := &x509.Certificate{Subject: pkix.Name{CommonName: "allowed-name"}}
		Expect(config.VerifyPeerCertificate(nil, [][]*x509.Certificate{{leaf}})).To(Succeed())
	})

	It("should reject a client certificate whose common name is not in the allowed names", func() {
		fakeAuthConfig.GetAllowedNamesFunc = func() ([]string, error) {
			return []string{"allowed-name"}, nil
		}

		configWatch.Reload()

		config, err := configWatch.GetConfig()
		Expect(err).ToNot(HaveOccurred())
		Expect(config.VerifyPeerCertificate).ToNot(BeNil())

		leaf := &x509.Certificate{Subject: pkix.Name{CommonName: "attacker"}}
		err = config.VerifyPeerCertificate(nil, [][]*x509.Certificate{{leaf}})
		Expect(err).To(MatchError(ContainSubstring(`common name "attacker" is not allowed`)))
	})

	It("should reject when no verified certificate chain is present", func() {
		fakeAuthConfig.GetAllowedNamesFunc = func() ([]string, error) {
			return []string{"allowed-name"}, nil
		}

		configWatch.Reload()

		config, err := configWatch.GetConfig()
		Expect(err).ToNot(HaveOccurred())
		Expect(config.VerifyPeerCertificate).ToNot(BeNil())

		err = config.VerifyPeerCertificate(nil, nil)
		Expect(err).To(MatchError(ContainSubstring("no verified client certificate chain")))
	})
})

type mockFileWatch struct {
	running   atomic.Bool
	callbacks map[string]func()
}

var _ filewatch.Watch = &mockFileWatch{}

func newMockFileWatch() *mockFileWatch {
	return &mockFileWatch{
		callbacks: make(map[string]func()),
	}
}

func (m *mockFileWatch) Add(path string, callback func()) error {
	m.callbacks[path] = callback
	return nil
}

func (m *mockFileWatch) Run(_ <-chan struct{}) error {
	panic("not implemented in mock")
}

func (m *mockFileWatch) IsRunning() bool {
	panic("not implemented in mock")
}

func (m *mockFileWatch) Trigger(path string) {
	for callbackPath, callback := range m.callbacks {
		if strings.HasPrefix(callbackPath, path) {
			callback()
		}
	}
}

func TestTlsConfig(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "TLS Config Suite")
}

// testCa is s self-signed certificate with that expires at 2033-07-23
const testCa = `-----BEGIN CERTIFICATE-----
MIIDCzCCAfMCFEZRPwRupWsOa/rvrr85Ekqn376xMA0GCSqGSIb3DQEBCwUAMEIx
CzAJBgNVBAYTAlhYMRUwEwYDVQQHDAxEZWZhdWx0IENpdHkxHDAaBgNVBAoME0Rl
ZmF1bHQgQ29tcGFueSBMdGQwHhcNMjMwNzI2MTM1NDU0WhcNMzMwNzIzMTM1NDU0
WjBCMQswCQYDVQQGEwJYWDEVMBMGA1UEBwwMRGVmYXVsdCBDaXR5MRwwGgYDVQQK
DBNEZWZhdWx0IENvbXBhbnkgTHRkMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIB
CgKCAQEAqQPy+9HOhIubR9VJis16B4x+U42dNzdHLBzUrzT0Cdjv13DwHDES0SMq
Bh/PfEfIEc7brXYUijrQM5VWQxMaDxMhm98UKo+XUaQ3r9k/jEQEXsNCj+hL3soU
fAdPM+u1uHkpGYaYJGh2N0viD2nyXOuSAquTQAAQ+Vqqz5Y7eU1qILRgZvhtpBa6
QMkYF0JOVRwhBRLSft/e05vqP6bc0th/2mGFnheXxvtPpP6sH1NuJSxi0/8kHPYF
PvfWdXe3MG/0bF/6Tw3IntjBlOe5D/Ks5sD8lsB/yNLMDKOqjWLje/9IX1uhb8zc
N8uTYrooFzp4z0U7Ir+xOZelOUC1KwIDAQABMA0GCSqGSIb3DQEBCwUAA4IBAQCG
d5/Xzb/NAVZHEos+6oX0Hi3f4D1jHmcah3yEId/KsrS7SKm8boFyR7FlXZzLqSLt
IB8tTXrzehafHNuLJHOWFM4X1J48M/68lvEc2xM5KrWtg2G3CppA+b2q17AaYiuB
OhJYPlr1w6N7/hO8/CQdzRfSPj84252MDehH03pAyxme5sH7iwI/yL623lqJrA96
HyGQSDOtbnHhtz1REz+FziJnMR6AGoeHE7d/sZZt8WKi1Cc2FN/fZvQNx7RxvVSZ
6hvTouSE74Op+DmgDst7a3P8rED5ZV3+Q0E9GRYJypiL3rz9z4mDy+U+L0ZROZad
50PIG1NMnPahDQa/IdGC
-----END CERTIFICATE-----
`
