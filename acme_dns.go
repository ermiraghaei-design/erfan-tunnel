package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/crypto/acme"
)

const dnsAccountKey = "acme-dns-account.key"
const dnsPendingFile = "panel-dns-challenge.json"
const dnsWildcardPendingFile = "panel-dns-wildcard.json"

type dnsProof struct {
	Name, Value, AuthorizationURI, ChallengeURI string
}

type dnsOrder struct {
	Domain, OrderURI, AuthorizationURI, ChallengeURI, Value string
	Zone                                                    string
	Expires                                                 time.Time
	Proofs                                                  []dnsProof
}

func dnsOrderFile(zone string) string {
	if zone != "" {
		return dnsWildcardPendingFile
	}
	return dnsPendingFile
}

func dnsCertificateNames(domain, zone string) []string {
	if zone != "" {
		return []string{zone, "*." + zone}
	}
	return []string{domain}
}

func readDNSOrder(dir, domain, zone string) (dnsOrder, bool) {
	var order dnsOrder
	err := readJSON(filepath.Join(dir, dnsOrderFile(zone)), &order)
	if order.Value != "" && len(order.Proofs) == 0 {
		order.Proofs = []dnsProof{{
			Name: "_acme-challenge." + domain, Value: order.Value,
			AuthorizationURI: order.AuthorizationURI, ChallengeURI: order.ChallengeURI,
		}}
	}
	return order, err == nil && order.Domain == domain && order.Zone == zone && time.Now().Before(order.Expires)
}

func requestDNSOrder(ctx context.Context, client *acme.Client, dir, domain, zone string) (dnsOrder, error) {
	if order, ok := readDNSOrder(dir, domain, zone); ok {
		return order, nil
	}
	names := dnsCertificateNames(domain, zone)
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return dnsOrder{}, err
	}
	if len(order.AuthzURLs) != len(names) {
		return dnsOrder{}, errors.New("unexpected number of authorizations")
	}
	pending := dnsOrder{Domain: domain, Zone: zone, OrderURI: order.URI, Expires: order.Expires}
	for _, uri := range order.AuthzURLs {
		auth, err := client.GetAuthorization(ctx, uri)
		if err != nil {
			return dnsOrder{}, err
		}
		expected := domain
		if zone != "" {
			expected = zone
		}
		if auth.Identifier.Value != expected {
			return dnsOrder{}, errors.New("unexpected authorization name")
		}
		if auth.Status == acme.StatusValid {
			continue
		}
		challenge := slices.IndexFunc(auth.Challenges, func(c *acme.Challenge) bool { return c.Type == "dns-01" })
		if challenge < 0 {
			return dnsOrder{}, errors.New("مرجع صدور، اعتبارسنجی DNS را ارائه نکرد.")
		}
		entry := auth.Challenges[challenge]
		value, err := client.DNS01ChallengeRecord(entry.Token)
		if err != nil {
			return dnsOrder{}, err
		}
		pending.Proofs = append(pending.Proofs, dnsProof{
			Name: "_acme-challenge." + expected, Value: value,
			AuthorizationURI: uri, ChallengeURI: entry.URI,
		})
	}
	if pending.Expires.IsZero() {
		pending.Expires = time.Now().Add(time.Hour)
	}
	err = writeJSON(filepath.Join(dir, dnsOrderFile(zone)), pending)
	return pending, err
}

func finishDNSOrder(ctx context.Context, client *acme.Client, dir string, pending dnsOrder) (certificateFiles, error) {
	for _, proof := range pending.Proofs {
		auth, err := client.GetAuthorization(ctx, proof.AuthorizationURI)
		if err != nil {
			return certificateFiles{}, err
		}
		switch auth.Status {
		case acme.StatusPending:
			if _, err = client.Accept(ctx, &acme.Challenge{URI: proof.ChallengeURI}); err != nil {
				return certificateFiles{}, err
			}
			if _, err = client.WaitAuthorization(ctx, proof.AuthorizationURI); err != nil {
				var invalid *acme.AuthorizationError
				if errors.As(err, &invalid) {
					os.Remove(filepath.Join(dir, dnsOrderFile(pending.Zone)))
				}
				return certificateFiles{}, err
			}
		case acme.StatusValid:
		default:
			os.Remove(filepath.Join(dir, dnsOrderFile(pending.Zone)))
			return certificateFiles{}, errors.New("درخواست DNS قبلی منقضی یا نامعتبر است.")
		}
	}
	return finalizeCertificate(ctx, client, pending.OrderURI, pending.Domain, dnsCertificateNames(pending.Domain, pending.Zone)...)
}
