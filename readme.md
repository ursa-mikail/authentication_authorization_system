# Authentication & Authorization System with Certificate-like Permits

A robust Python-based authentication and authorization system that issues signed permits (similar to certificates) for both human users and machine workloads. The system implements group-based access control with relationship tracking and cryptographic signatures.

## Features

- **🔐 Certificate-like Permits**: Each permit is cryptographically signed using HMAC-SHA256
- **⏰ Time-based Expiry**: Permits have issuance and expiration timestamps
- **👥 Group-based Membership**: Entities can belong to multiple groups with inherited permissions
- **🤝 Relationship Tracking**: Support for various relationship types between entities
- **💻 Human & Machine Support**: Unified handling for both user and workload identities
- **🔍 Tamper-evident**: Signatures ensure permit integrity
- **📦 Scoped Permits**: Ability to issue limited-time, scoped permits for specific operations

## System Flow

1. **Authentication Phase**: Entity presents credentials → Server verifies identity
2. **Authorization Phase**: Authenticated entity requests permit → Server issues signed permit with allowed workloads
3. **Access Phase**: Entity presents permit → Server verifies signature & expiry → Grants/denies access


## System Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                     AUTHENTICATION & AUTHORIZATION SYSTEM           │
│                          (Certificate-like Permits)                  │
└─────────────────────────────────────────────────────────────────────┘

                              ┌─────────────────┐
                              │   ENTITY TYPES  │
                              ├─────────────────┤
                              │  ┌───────────┐  │
                              │  │   HUMAN   │  │
                              │  │  (Users)  │  │
                              │  └───────────┘  │
                              │  ┌───────────┐  │
                              │  │  MACHINE  │  │
                              │  │(Workloads)│  │
                              │  └───────────┘  │
                              └─────────────────┘

                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────┐
│                         AUTHENTICATION FLOW                          │
│                              (Step 1)                                 │
├─────────────────────────────────────────────────────────────────────┤
│                                                                       │
│  ┌────────┐     ┌────────┐     ┌────────────┐     ┌──────────────┐ │
│  │ Entity  │────▶│ Auth   │────▶│  Identity  │────▶│  Authenticated│ │
│  │ Request │     │ Server │     │ Verification│     │   Entity     │ │
│  └────────┘     └────────┘     └────────────┘     └──────────────┘ │
│       │              │               │                    │          │
│       │              │               │                    │          │
│       ▼              ▼               ▼                    ▼          │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │  Credentials: Password, API Keys, Certificates, Tokens       │   │
│  └──────────────────────────────────────────────────────────────┘   │
│                                                                       │
└─────────────────────────────────────────────────────────────────────┘

                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────┐
│                         AUTHORIZATION FLOW                           │
│                              (Step 2)                                 │
├─────────────────────────────────────────────────────────────────────┤
│                                                                       │
│  ┌──────────────┐     ┌─────────────────┐     ┌─────────────────┐   │
│  │ Authenticated │────▶│ Permission      │────▶│  Group-based    │   │
│  │   Entity      │     │ Collection      │     │  Membership     │   │
│  └──────────────┘     └─────────────────┘     └─────────────────┘   │
│                              │                      │                │
│                              ▼                      ▼                │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │                    PERMIT GENERATION                           │   │
│  ├──────────────────────────────────────────────────────────────┤   │
│  │  ┌─────────────────────────────────────────────────────┐     │   │
│  │  │                   PERMIT STRUCTURE                   │     │   │
│  │  ├─────────────────────────────────────────────────────┤     │   │
│  │  │ • Subject ID: user:alice                             │     │   │
│  │  │ • Subject Type: human/machine                        │     │   │
│  │  │ • Groups: [developers, project-x]                    │     │   │
│  │  │ • Permissions:                                        │     │   │
│  │  │   - resource: code, action: read                     │     │   │
│  │  │   - resource: code, action: write                    │     │   │
│  │  │ • Relations: [manages: build-server]                 │     │   │
│  │  │ • Issued At: 2024-01-01 00:00:00                     │     │   │
│  │  │ • Expires At: 2024-01-02 00:00:00                    │     │   │
│  │  │ • Signature: HMAC-SHA256(...)                        │     │   │
│  │  └─────────────────────────────────────────────────────┘     │   │
│  └──────────────────────────────────────────────────────────────┘   │
│                              │                                        │
│                              ▼                                        │
│                     ┌─────────────────┐                             │
│                     │  SIGNED PERMIT  │                             │
│                     │  (Like a Cert)  │                             │
│                     └─────────────────┘                             │
└─────────────────────────────────────────────────────────────────────┘

                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    ACCESS CONTROL & VERIFICATION                     │
├─────────────────────────────────────────────────────────────────────┤
│                                                                       │
│  ┌──────────────┐     ┌─────────────────┐     ┌─────────────────┐   │
│  │   Resource   │     │  Permit         │     │  Signature      │   │
│  │   Request    │────▶│  Verification   │────▶│  Validation     │   │
│  └──────────────┘     └─────────────────┘     └─────────────────┘   │
│                              │                      │                │
│                              ▼                      ▼                │
│                    ┌─────────────────────────────────────┐          │
│                    │         ACCESS DECISION              │          │
│                    ├─────────────────────────────────────┤          │
│                    │  ✓ Permit Valid & Not Expired       │          │
│                    │  ✓ Resource matches permission      │          │
│                    │  ✓ Action authorized                │          │
│                    │  ✓ Constraints satisfied            │          │
│                    └─────────────────────────────────────┘          │
│                              │                                        │
│                              ▼                                        │
│                    ┌─────────────────┐     ┌─────────────────┐      │
│                    │    GRANTED      │     │    DENIED       │      │
│                    │    ACCESS       │     │    ACCESS       │      │
│                    └─────────────────┘     └─────────────────┘      │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│                        RELATIONSHIP TYPES                            │
├─────────────────────────────────────────────────────────────────────┤
│                                                                       │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐          │
│  │  MEMBER_OF   │    │    OWNS      │    │  CAN_ACCESS  │          │
│  │  (Groups)    │    │ (Resources)  │    │ (Resources)  │          │
│  └──────────────┘    └──────────────┘    └──────────────┘          │
│                                                                       │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐          │
│  │   MANAGES    │    │  EXECUTES    │    │              │          │
│  │ (Entities)   │    │(Workloads)   │    │              │          │
│  └──────────────┘    └──────────────┘    └──────────────┘          │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│                    EXAMPLE USE CASES                                 │
├─────────────────────────────────────────────────────────────────────┤
│                                                                       │
│  HUMAN WORKFLOW                       MACHINE WORKFLOW              │
│  ┌─────────────────┐                  ┌─────────────────┐           │
│  │ 1. User Login   │                  │ 1. Service Auth │           │
│  │ 2. Get Identity │                  │ 2. Get Permit   │           │
│  │ 3. Request      │                  │ 3. Execute Job  │           │
│  │    Permit       │                  │ 4. Access API   │           │
│  │ 4. Access Code  │                  │ 5. Report Status│           │
│  │ 5. Deploy       │                  │ 6. Renew Permit │           │
│  └─────────────────┘                  └─────────────────┘           │
│                                                                       │
│  ┌─────────────────────────────────────────────────────────────┐    │
│  │  Alice (Developer)            Build Server (CI/CD)          │    │
│  │  ├── Member of: developers    ├── Member of: ci-cd          │    │
│  │  ├── Can: read/write code     ├── Can: execute builds       │    │
│  │  └── Manages: build-server    └── Executes: project-x/build │    │
│  └─────────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────┘
```

### Quick Start

```
from auth_system import AuthServer, Entity, EntityType, Permission, RelationType

# Initialize auth server
auth_server = AuthServer(secret_key="your-secret-key")

# Register entities
alice = Entity(
    id="user:alice",
    name="Alice Smith",
    type=EntityType.HUMAN,
    groups={"group:developers", "group:project-x"},
    attributes={"department": "engineering"}
)
auth_server.register_entity(alice)

# Add permissions
auth_server.add_permission(
    "group:developers",
    Permission(resource="project-x/code", action="read")
)

# Add relationships
auth_server.add_relation(
    "user:alice",
    RelationType.MANAGES,
    "machine:build-server-01"
)

# Authenticate
entity = auth_server.authenticate("user:alice")

# Get signed permit
permit = auth_server.get_authorization_permit(entity, validity_hours=24)

# Check access
if auth_server.check_access(permit, "project-x/code", "read"):
    print("Access granted!")
```

### Core Components
1. Entity Types

```
class EntityType(Enum):
    HUMAN = "human"      # Human users
    MACHINE = "machine"  # Machine workloads
```

2. Relationship Types

```
class RelationType(Enum):
    MEMBER_OF = "member_of"    # Group membership
    OWNS = "owns"              # Resource ownership
    CAN_ACCESS = "can_access"  # Resource access
    MANAGES = "manages"        # Management relationships
    EXECUTES = "executes"      # Execution permissions
```

3. Permit Structure

```
@dataclass
class Permit:
    subject_id: str                    # Entity identifier
    subject_type: EntityType            # Human or machine
    permissions: List[Permission]       # Allowed actions
    groups: List[str]                   # Group memberships
    relations: List[Dict]               # Entity relationships
    issued_at: int                       # Timestamp
    expires_at: int                       # Expiration
    signature: Optional[str]             # HMAC signature
    issuer: str                          # Issuing authority
```


# API Reference

## AuthServer Class

| Method | Description | Parameters | Returns |
|--------|-------------|------------|---------|
| `register_entity()` | Register a new entity | `entity: Entity` | `None` |
| `add_permission()` | Add permission for entity/group | `subject_id: str, permission: Permission` | `None` |
| `add_relation()` | Add relationship between entities | `subject_id: str, relation_type: RelationType, target_id: str` | `None` |
| `authenticate()` | Authenticate an entity | `entity_id: str, credentials: Optional[Dict]` | `Optional[Entity]` |
| `get_authorization_permit()` | Issue signed permit | `entity: Entity, validity_hours: int` | `Permit` |
| `verify_permit()` | Verify permit signature & expiry | `permit: Permit` | `bool` |
| `check_access()` | Check if permit grants access | `permit: Permit, resource: str, action: str` | `bool` |

