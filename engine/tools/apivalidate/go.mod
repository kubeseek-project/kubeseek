// Keeps the validator source out of the engine module. build.ps1 builds it
// in a per-version module that requires k8s.io/kubernetes at that version.
module apivalidate

go 1.24
