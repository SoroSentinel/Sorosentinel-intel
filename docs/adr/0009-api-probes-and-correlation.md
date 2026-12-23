# ADR 0009 — API probes and request correlation

Proposed for issues #208–211.

Use GET /healthz for process liveness. GET /readyz checks the database under
the request deadline and requires a servable latest snapshot on at least one
network. A testnet-only deployment can therefore become ready. Both probes
return an empty 200 on success. Readiness failures return the existing 503
envelope without dependency details.

Accept exactly one X-Request-Id matching the existing v1 response format
of 16 lowercase hexadecimal characters. Generate a fresh ID otherwise.
The ID correlates context, responses and logs. Clients can reuse IDs, so
they cannot establish identity or uniqueness. Panic logs include function
names without argument values, file paths or panic data.
