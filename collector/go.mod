module github.com/kubeseek-project/kubeseek/collector

go 1.27.4

require (
	go.yaml.in/yaml/v3 v3.0.4
	github.com/kubeseek-project/kubeseek/contracts v0.0.0
)

require (
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3 // indirect
	golang.org/x/text v0.40.0 // indirect
)

replace github.com/kubeseek-project/kubeseek/contracts => ../contracts
