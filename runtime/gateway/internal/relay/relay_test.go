package relay

import (
	"strings"
	"testing"
	"time"
)

func TestSubject(t *testing.T) {
	org := "11111111-1111-4111-8111-111111111111"
	cases := map[string]string{
		"tool.executed":   SubjectPrefix + "." + org + ".tool.executed",
		"content.flagged": SubjectPrefix + "." + org + ".content.flagged",
		"Weird Type*>":    SubjectPrefix + "." + org + ".weird_type__",
		"":                SubjectPrefix + "." + org + ".unknown",
		"...":             SubjectPrefix + "." + org + ".unknown",
	}
	for eventType, want := range cases {
		if got := Subject(org, eventType); got != want {
			t.Errorf("Subject(%q) = %q, want %q", eventType, got, want)
		}
		if strings.ContainsAny(Subject(org, eventType), " *>") {
			t.Errorf("subject for %q contains a wildcard or space", eventType)
		}
	}
}

func TestObjectKey(t *testing.T) {
	event := Event{
		ID:             "22222222-2222-4222-8222-222222222222",
		OrganizationID: "11111111-1111-4111-8111-111111111111",
		OccurredAt:     time.Date(2026, 11, 30, 23, 59, 0, 0, time.FixedZone("EAT", 3*3600)),
	}
	want := "11111111-1111-4111-8111-111111111111/2026/11/30/22222222-2222-4222-8222-222222222222.json"
	if got := ObjectKey(event); got != want {
		t.Fatalf("ObjectKey = %q", got)
	}
}

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestLoadConfig(t *testing.T) {
	base := map[string]string{
		"DATABASE_URL": "postgres://agentshield:agentshield@127.0.0.1:5432/agentshield",
		"NATS_URL":     "nats://127.0.0.1:4222",
	}
	config, err := LoadConfig(env(base))
	if err != nil {
		t.Fatal(err)
	}
	if config.Addr != "127.0.0.1:8083" || config.Batch != 100 || config.Evidence != nil {
		t.Fatalf("config = %+v", config)
	}

	withMinio := map[string]string{"MINIO_ENDPOINT": "127.0.0.1:9000", "MINIO_ROOT_USER": "u", "MINIO_ROOT_PASSWORD": "p"}
	for key, value := range base {
		withMinio[key] = value
	}
	config, err = LoadConfig(env(withMinio))
	if err != nil || config.Evidence == nil || config.Evidence.Bucket != "agentshield-evidence" || config.Evidence.AccessKey != "u" {
		t.Fatalf("evidence config = %+v err = %v", config.Evidence, err)
	}

	bad := []map[string]string{
		{"NATS_URL": "nats://127.0.0.1:4222"},
		{"DATABASE_URL": base["DATABASE_URL"]},
		{"DATABASE_URL": base["DATABASE_URL"], "NATS_URL": "http://127.0.0.1:4222"},
		{"DATABASE_URL": base["DATABASE_URL"], "NATS_URL": base["NATS_URL"], "RELAY_BATCH": "0"},
		{"DATABASE_URL": base["DATABASE_URL"], "NATS_URL": base["NATS_URL"], "MINIO_ENDPOINT": "http://minio:9000", "MINIO_ROOT_USER": "u", "MINIO_ROOT_PASSWORD": "p"},
		{"DATABASE_URL": base["DATABASE_URL"], "NATS_URL": base["NATS_URL"], "MINIO_ENDPOINT": "minio:9000"},
		// Production: owner role, plain NATS to another host, plain MinIO to another host.
		{"AGENTSHIELD_ENV": "production", "DATABASE_URL": base["DATABASE_URL"], "NATS_URL": base["NATS_URL"]},
		{"AGENTSHIELD_ENV": "production", "DATABASE_URL": "postgres://agentshield_app:x@db/agentshield", "NATS_URL": "nats://nats.internal:4222"},
		{"AGENTSHIELD_ENV": "production", "DATABASE_URL": "postgres://agentshield_app:x@db/agentshield", "NATS_URL": "tls://nats.internal:4222",
			"MINIO_ENDPOINT": "minio.internal:9000", "MINIO_ACCESS_KEY": "u", "MINIO_SECRET_KEY": "p"},
	}
	for i, values := range bad {
		if _, err := LoadConfig(env(values)); err == nil {
			t.Errorf("case %d accepted: %v", i, values)
		}
	}
	good := map[string]string{
		"AGENTSHIELD_ENV": "production", "DATABASE_URL": "postgres://agentshield_app:x@db/agentshield",
		"NATS_URL": "tls://nats.internal:4222", "MINIO_ENDPOINT": "minio.internal:9000",
		"MINIO_ACCESS_KEY": "u", "MINIO_SECRET_KEY": "p", "MINIO_USE_SSL": "true",
	}
	if _, err := LoadConfig(env(good)); err != nil {
		t.Fatalf("production config rejected: %v", err)
	}
}
