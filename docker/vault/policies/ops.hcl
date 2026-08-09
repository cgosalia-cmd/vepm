# Minimal ops policy used by local posture tests.
path "sys/policies/*" {
  capabilities = ["read", "list"]
}
