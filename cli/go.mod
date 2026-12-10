module github.com/kubeseek-project/kubeseek/cli

go 1.27.4

require (
	github.com/spf13/cobra v1.10.2
	github.com/spf13/pflag v1.0.9
	github.com/kubeseek-project/kubeseek/contracts v0.0.0
)

require (
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3 // indirect
	go.yaml.in/yaml/v3 v3.0.4 // indirect
	golang.org/x/text v0.40.0 // indirect
)

replace github.com/kubeseek-project/kubeseek/contracts => ../contracts
