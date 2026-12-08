// Copyright (c) 2026 Cohere Inc.
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/opencontainers/go-digest"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

const (
	githubActionsIssuer = "https://token.actions.githubusercontent.com"
	slsaProvenanceV1    = "https://slsa.dev/provenance/v1"
)

// signatureVerifier checks what gh attestation verify checks with --repo,
// --signer-workflow and --deny-self-hosted-runners, and that the workflow ran
// for a <tag_prefix>* tag.
type signatureVerifier struct {
	verifier  *verify.Verifier
	identity  verify.CertificateIdentity
	refPrefix string
}

func newSignatureVerifier(cfg *config, trusted root.TrustedMaterial) (*signatureVerifier, error) {
	v, err := verify.NewVerifier(trusted,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1))
	if err != nil {
		return nil, err
	}
	refPrefix := "refs/tags/" + cfg.TagPrefix
	san, err := verify.NewSANMatcher("", "^"+regexp.QuoteMeta("https://github.com/"+cfg.SignerWorkflow+"@"+refPrefix)+`[A-Za-z0-9._-]+$`)
	if err != nil {
		return nil, err
	}
	issuer, err := verify.NewIssuerMatcher(githubActionsIssuer, "")
	if err != nil {
		return nil, err
	}
	identity, err := verify.NewCertificateIdentity(san, issuer, certificate.Extensions{
		SourceRepositoryURI: "https://github.com/" + cfg.SourceRepository,
		RunnerEnvironment:   "github-hosted",
	})
	if err != nil {
		return nil, err
	}
	return &signatureVerifier{verifier: v, identity: identity, refPrefix: refPrefix}, nil
}

func (s *signatureVerifier) verify(bundleJSON []byte, d digest.Digest) (provenance, error) {
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return provenance{}, err
	}
	sum, err := hex.DecodeString(d.Encoded())
	if err != nil {
		return provenance{}, err
	}
	res, err := s.verifier.Verify(&b, verify.NewPolicy(
		verify.WithArtifactDigest(string(d.Algorithm()), sum),
		verify.WithCertificateIdentity(s.identity)))
	if err != nil {
		return provenance{}, err
	}
	if res.Statement == nil || res.Statement.PredicateType != slsaProvenanceV1 {
		return provenance{}, fmt.Errorf("not %s provenance", slsaProvenanceV1)
	}
	cert := res.Signature.Certificate
	if !strings.HasPrefix(cert.SourceRepositoryRef, s.refPrefix) {
		return provenance{}, fmt.Errorf("built from %s, not a %s* tag", cert.SourceRepositoryRef, s.refPrefix)
	}
	return provenance{
		Tag:    strings.TrimPrefix(cert.SourceRepositoryRef, "refs/tags/"),
		Commit: cert.SourceRepositoryDigest,
		Run:    cert.RunInvocationURI,
	}, nil
}
