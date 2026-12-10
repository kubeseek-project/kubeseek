module github.com/kubeseek-project/kubeseek/recommend

go 1.27.4

require (
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	go.yaml.in/yaml/v3 v3.0.4
)

require golang.org/x/text v0.40.0 // indirect

require github.com/kubeseek-project/kubeseek/contracts v0.0.0

replace github.com/kubeseek-project/kubeseek/contracts => ../contracts
