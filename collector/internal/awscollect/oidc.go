package awscollect

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/kubeseek-project/kubeseek/contracts/observation"
)

// The oidc_providers section: the IAM OIDC identity provider IRSA needs for
// the cluster's OIDC issuer. One provider is looked up, by the ARN built
// from the cluster ARN (partition, account) and the issuer. NoSuchEntity is
// recorded as an entry with exists=false in a COMPLETE section, so that
// "confirmed absent" differs from "not looked up" (no entry, section not
// COMPLETE). Thumbprints and tags are never kept.

// oidcProviderTarget is the provider ARN and issuer host/path to look up,
// or the section status when there is nothing to look up.
func oidcProviderTarget(clusterObj map[string]any) (arn, hostPath string, status map[string]any) {
	if clusterObj == nil {
		return "", "", statusEntry(observation.AWSStatusNotCollected, "cluster_not_collected")
	}
	issuer, _ := clusterObj["oidc_issuer"].(string)
	if strings.TrimSpace(issuer) == "" {
		// no issuer, no provider to look up: complete and empty
		return "", "", statusEntry(observation.AWSStatusComplete, "cluster_oidc_issuer_absent")
	}
	clusterARN, _ := clusterObj["arn"].(string)
	arn, ok := observation.OIDCProviderARNForIssuer(clusterARN, issuer)
	if !ok {
		return "", "", statusEntry(observation.AWSStatusNotCollected, "oidc_provider_arn_unresolved")
	}
	hostPath, _ = observation.OIDCIssuerHostPath(issuer)
	return arn, hostPath, nil
}

func absentOIDCProvider(arn string) []any {
	return []any{map[string]any{"arn": arn, "exists": false}}
}

func collectLiveOIDCProviders(ctx context.Context, runner Runner, clusterObj map[string]any) ([]any, map[string]any, error) {
	arn, hostPath, st := oidcProviderTarget(clusterObj)
	if st != nil {
		return nil, st, nil
	}
	raw, err := runJSONObject(ctx, runner, []string{"iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", arn})
	if err != nil {
		switch {
		case errors.Is(err, ErrCLINotFound):
			return nil, nil, fmt.Errorf("aws CLI not found in PATH (%w)", err)
		case errors.Is(err, ErrNotFound):
			return absentOIDCProvider(arn), statusEntry(observation.AWSStatusComplete, ""), nil
		}
		return nil, classifySectionError(err, "iam_get_open_id_connect_provider"), nil
	}
	proj, perr := projectOIDCProvider(raw, arn, hostPath)
	if errors.Is(perr, errOIDCURLMismatch) {
		return nil, statusEntry(observation.AWSStatusError, "oidc_provider_url_mismatch"), nil
	}
	if perr != nil {
		return nil, statusEntry(observation.AWSStatusError, "oidc_provider_parse_failed"), nil
	}
	return []any{proj}, statusEntry(observation.AWSStatusComplete, ""), nil
}

// loadSavedOIDCProviders reads `aws iam get-open-id-connect-provider` output
// (oidc-provider.json, or several in oidc-providers/) and, to prove a
// provider absent offline, `aws iam list-open-id-connect-providers` output
// (list-open-id-connect-providers.json: the account's complete list).
func loadSavedOIDCProviders(dir string, clusterObj map[string]any) ([]any, map[string]any, error) {
	arn, hostPath, st := oidcProviderTarget(clusterObj)
	if st != nil {
		return nil, st, nil
	}
	payloads, hasGet, err := readOptionalJSONPayloads(filepath.Join(dir, "oidc-provider.json"), filepath.Join(dir, "oidc-providers"))
	if err != nil {
		return nil, nil, fmt.Errorf("aws input oidc-provider: %w", err)
	}
	listRaw, hasList, err := readOptionalJSONObject(filepath.Join(dir, "list-open-id-connect-providers.json"))
	listMalformed := errors.Is(err, errMalformed)
	if err != nil && !listMalformed {
		return nil, nil, fmt.Errorf("aws input list-open-id-connect-providers.json: %w", err)
	}
	if !hasGet && !hasList {
		return nil, statusEntry(observation.AWSStatusNotCollected, "saved_file_not_present"), nil
	}
	// get output has no ARN: it is matched by its URL; providers of other
	// clusters in the same files are skipped
	for _, m := range payloads {
		if proj, perr := projectOIDCProvider(m, arn, hostPath); perr == nil {
			return []any{proj}, statusEntry(observation.AWSStatusComplete, ""), nil
		}
	}
	if hasList {
		if listMalformed {
			return nil, statusEntry(observation.AWSStatusError, "list_open_id_connect_providers_malformed"), nil
		}
		listed, lerr := listedOIDCProviderARNs(listRaw)
		if lerr != nil {
			return nil, statusEntry(observation.AWSStatusError, "list_open_id_connect_providers_malformed"), nil
		}
		if !listed[strings.ToLower(arn)] {
			return absentOIDCProvider(arn), statusEntry(observation.AWSStatusComplete, ""), nil
		}
		// listed, but its URL and audiences were not saved
		return nil, statusEntry(observation.AWSStatusNotCollected, "saved_oidc_provider_details_missing"), nil
	}
	return nil, statusEntry(observation.AWSStatusNotCollected, "saved_oidc_provider_missing"), nil
}

// listedOIDCProviderARNs reads list-open-id-connect-providers output
// ({"OpenIDConnectProviderList":[{"Arn":...}]}); ARNs are lower-cased, so a
// provider differing only in case counts as listed (never as absent).
func listedOIDCProviderARNs(raw map[string]any) (map[string]bool, error) {
	items, ok := raw["OpenIDConnectProviderList"].([]any)
	if !ok {
		return nil, errMalformed
	}
	out := map[string]bool{}
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, errMalformed
		}
		a, _ := m["Arn"].(string)
		if a == "" {
			return nil, errMalformed
		}
		out[strings.ToLower(a)] = true
	}
	return out, nil
}
