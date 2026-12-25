package pki

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"
)

// InspectionCertificate creates a short-lived, single-name leaf. The CA key
// never leaves the vault. VPN and panel certificate authorities are ineligible.
func (m *Manager) InspectionCertificate(id, host string) (tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var empty tls.Certificate
	if !validDNS(host, false) {
		return empty, errors.New("недопустимое имя TLS")
	}
	rec, e := m.get(id)
	if e != nil || rec.Kind != "inspection" || rec.RevokedAt != nil {
		return empty, errors.New("нужен выделенный CA для HTTPS")
	}
	ca, key, e := parseCA(rec)
	if e != nil {
		return empty, e
	}
	now := m.now().UTC()
	if now.Before(ca.NotBefore) || now.Add(time.Hour).After(ca.NotAfter) {
		return empty, errors.New("обновите CA для HTTPS")
	}
	leaf, _, e := keyMaterial()
	if e != nil {
		return empty, e
	}
	sn, e := serial()
	if e != nil {
		return empty, e
	}
	tpl := &x509.Certificate{SerialNumber: sn, DNSNames: []string{host}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, tpl, ca, &leaf.PublicKey, key)
	if e != nil {
		return empty, e
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leaf}, nil
}

func (m *Manager) InspectionConfig() ([]byte, error) {
	var raw []byte
	err := m.db.QueryRow("SELECT body FROM https_policy WHERE id=1").Scan(&raw)
	return raw, err
}
func (m *Manager) SaveInspectionConfig(raw []byte) error {
	_, e := m.db.Exec("UPDATE https_policy SET body=? WHERE id=1", raw)
	return e
}
