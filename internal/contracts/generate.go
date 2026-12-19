package contracts

//go:generate go run ./internal/genadmin ../../api/openapi/admin.yaml admin_handlers.gen.go
//go:generate go run ./crdgen/cmd/crdgen -root ../..
