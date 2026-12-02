package api

import "embed"

// OpenAPI holds the OpenAPI 3.1 documents as openapi/<name>.yaml, so fakes
// and contract test suites validate against the same files the generators
// read (issue #9).
//
//go:embed openapi/*.yaml
var OpenAPI embed.FS

// Schemas holds the JSON Schemas as schema/<name>.json.
//
//go:embed schema/*.json
var Schemas embed.FS

// ProtoExamples holds the Protobuf JSON examples as
// proto/examples/<full message name>.<case>.json. The gRPC fakes use them as
// default responses and the contract test suites as requests.
//
//go:embed proto/examples/*.json
var ProtoExamples embed.FS
