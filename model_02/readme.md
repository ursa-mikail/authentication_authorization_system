```
Principal kinds: HUMAN or MACHINE (service accounts, CI runners, daemons)
Groups: named membership sets, supports nesting (admin ⊃ platform-eng)
Relations: typed directed edges — alice manages bob, svc-deploy deploys-to prod-k8s-cluster
Permit: the signed JSON document, verifiable offline by any party holding the server secret
Expiry: hard-capped at 72 h, configurable per request; stale permits auto-expire
Tamper detection: mutating any field in a permit invalidates the signature
```
```
models.py 	Data classes — Principal, Group, Relation, PermitRequest, Permit
crypto.py 	HMAC-SHA256 signing & verification of Permit documents
registry.py 	In-memory store for identities, groups, relations, permits
server.py 	AuthorizationServer — the two-step flow + policy engine
client.py 	Demo script with 5 scenarios
```

