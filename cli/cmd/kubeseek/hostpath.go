package main

import (
	"regexp"
	"strings"
)

// A file kubelet keeps for a Pod volume, such as the ServiceAccount token
// /var/lib/kubelet/pods/<Pod uid>/volumes/kubernetes.io~projected/<volume>/token,
// is shown without the Pod uid and the volume plugin, which take most of a
// line: /var/lib/kubelet/pods/…/<volume>/token. Only the shown text is
// shortened; the reports keep the whole path.
var kubeletPodFile = regexp.MustCompile(`^(.*/pods/)[^/]+/volumes/[^/]+/(.+)$`)

// shortHostPath is a host path as shown.
func shortHostPath(p string) string {
	return kubeletPodFile.ReplaceAllString(p, "$1…/$2")
}

// shortHostLabel is a relation end's label as shown: "HostFile
// <node>:<path>" with its path shortened, any other label as it is.
func shortHostLabel(label string) string {
	const pre = "HostFile "
	rest, ok := strings.CutPrefix(label, pre)
	if !ok {
		return label
	}
	node, path, ok := strings.Cut(rest, ":")
	if !ok {
		return label
	}
	return pre + node + ":" + shortHostPath(path)
}
