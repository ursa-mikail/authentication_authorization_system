import json
import hashlib
import hmac
import time
import base64
from dataclasses import dataclass, asdict, field
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Set, Union, Any
from enum import Enum
import secrets

class EntityType(Enum):
    HUMAN = "human"
    MACHINE = "machine"
    
    def __str__(self):
        return self.value

class RelationType(Enum):
    MEMBER_OF = "member_of"
    OWNS = "owns"
    CAN_ACCESS = "can_access"
    MANAGES = "manages"
    EXECUTES = "executes"
    
    def __str__(self):
        return self.value

@dataclass
class Entity:
    """Represents a user or machine identity"""
    id: str
    name: str
    type: EntityType
    groups: Set[str]
    attributes: Dict[str, str]
    
    def to_dict(self):
        """Convert to dictionary for JSON serialization"""
        return {
            "id": self.id,
            "name": self.name,
            "type": self.type.value,
            "groups": list(self.groups),
            "attributes": self.attributes
        }

@dataclass
class Permission:
    """Represents a specific permission"""
    resource: str  # e.g., "namespace/project", "service", "api"
    action: str    # e.g., "read", "write", "execute", "admin"
    constraints: Optional[Dict] = None  # e.g., {"ip_range": ["10.0.0.0/8"], "time_window": "business_hours"}
    
    def to_dict(self):
        """Convert to dictionary for JSON serialization"""
        return {
            "resource": self.resource,
            "action": self.action,
            "constraints": self.constraints
        }

@dataclass
class Permit:
    """The signed authorization permit"""
    subject_id: str
    subject_type: EntityType
    permissions: List[Permission]
    groups: List[str]
    relations: List[Dict[str, str]]  # e.g., [{"type": "member_of", "target": "group:developers"}]
    issued_at: int  # timestamp
    expires_at: int  # timestamp
    signature: Optional[str] = None
    issuer: str = "auth-server"
    
    def to_dict(self):
        """Convert to dictionary for JSON serialization"""
        return {
            "subject_id": self.subject_id,
            "subject_type": self.subject_type.value if self.subject_type else None,
            "permissions": [p.to_dict() for p in self.permissions],
            "groups": self.groups,
            "relations": self.relations,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "signature": self.signature,
            "issuer": self.issuer
        }

class PermitEncoder(json.JSONEncoder):
    """Custom JSON encoder for Permit objects"""
    def default(self, obj):
        if isinstance(obj, EntityType):
            return obj.value
        if isinstance(obj, RelationType):
            return obj.value
        if isinstance(obj, Permission):
            return obj.to_dict()
        if isinstance(obj, Permit):
            return obj.to_dict()
        if isinstance(obj, Entity):
            return obj.to_dict()
        if isinstance(obj, set):
            return list(obj)
        return super().default(obj)

class PermitSigner:
    """Handles signing and verification of permits"""
    
    def __init__(self, secret_key: str):
        self.secret_key = secret_key.encode('utf-8')
    
    def sign_permit(self, permit: Permit) -> str:
        """Sign the permit data"""
        permit_dict = permit.to_dict()
        # Remove signature before signing
        permit_dict.pop('signature', None)
        
        # Create canonical JSON string
        permit_json = json.dumps(permit_dict, sort_keys=True, separators=(',', ':'), cls=PermitEncoder)
        
        # Create HMAC signature
        signature = hmac.new(
            self.secret_key,
            permit_json.encode('utf-8'),
            hashlib.sha256
        ).hexdigest()
        
        return signature
    
    def verify_permit(self, permit: Permit) -> bool:
        """Verify the permit signature"""
        if not permit.signature:
            return False
        
        expected_signature = self.sign_permit(permit)
        return hmac.compare_digest(permit.signature, expected_signature)

class AuthServer:
    """Main authentication and authorization server"""
    
    def __init__(self, secret_key: str):
        self.signer = PermitSigner(secret_key)
        self.entities: Dict[str, Entity] = {}
        self.group_memberships: Dict[str, Set[str]] = {}  # group -> set of entity ids
        self.permission_matrix: Dict[str, List[Permission]] = {}  # entity/group id -> permissions
        self.relations: List[Dict] = []  # Store relationships
        
    def register_entity(self, entity: Entity):
        """Register a user or machine"""
        self.entities[entity.id] = entity
        # Update group memberships
        for group in entity.groups:
            if group not in self.group_memberships:
                self.group_memberships[group] = set()
            self.group_memberships[group].add(entity.id)
    
    def add_permission(self, subject_id: str, permission: Permission):
        """Add permission for an entity or group"""
        if subject_id not in self.permission_matrix:
            self.permission_matrix[subject_id] = []
        self.permission_matrix[subject_id].append(permission)
    
    def add_relation(self, subject_id: str, relation_type: RelationType, target_id: str):
        """Add a relationship between entities"""
        self.relations.append({
            "subject": subject_id,
            "type": relation_type.value,
            "target": target_id,
            "created_at": int(time.time())
        })
    
    def authenticate(self, entity_id: str, credentials: Optional[Dict] = None) -> Optional[Entity]:
        """
        Step 1: Authentication - verify who they are
        In production, implement proper authentication (password, certificates, tokens)
        """
        entity = self.entities.get(entity_id)
        if not entity:
            return None
        
        # Simple authentication check - in production, validate credentials properly
        if credentials:
            # Example: check API key, password, etc.
            pass
            
        return entity
    
    def get_authorization_permit(self, entity: Entity, validity_hours: int = 24) -> Permit:
        """
        Step 2: Authorization - issue signed permit with allowed workloads
        """
        # Collect all permissions for the entity (direct + group-based)
        all_permissions = []
        all_groups = list(entity.groups)
        all_relations = []
        
        # Add direct permissions
        if entity.id in self.permission_matrix:
            all_permissions.extend(self.permission_matrix[entity.id])
        
        # Add group-based permissions
        for group in entity.groups:
            if group in self.permission_matrix:
                all_permissions.extend(self.permission_matrix[group])
        
        # Add group membership relations
        for group in entity.groups:
            all_relations.append({
                "type": RelationType.MEMBER_OF.value,
                "target": f"group:{group}"
            })
        
        # Add other relations
        for relation in self.relations:
            if relation["subject"] == entity.id:
                all_relations.append({
                    "type": relation["type"],
                    "target": relation["target"]
                })
        
        # Create permit
        permit = Permit(
            subject_id=entity.id,
            subject_type=entity.type,
            permissions=all_permissions,
            groups=all_groups,
            relations=all_relations,
            issued_at=int(time.time()),
            expires_at=int(time.time() + (validity_hours * 3600)),
            issuer="auth-server"
        )
        
        # Sign the permit
        permit.signature = self.signer.sign_permit(permit)
        
        return permit
    
    def verify_permit(self, permit: Permit) -> bool:
        """Verify a permit is valid and not expired"""
        # Check expiration
        if permit.expires_at < time.time():
            return False
        
        # Verify signature
        return self.signer.verify_permit(permit)
    
    def check_access(self, permit: Permit, resource: str, action: str) -> bool:
        """Check if a permit grants access to a specific resource/action"""
        if not self.verify_permit(permit):
            return False
        
        for permission in permit.permissions:
            if permission.resource == resource and permission.action == action:
                # Check constraints if any
                if permission.constraints:
                    # Implement constraint checking here
                    # Example: IP range, time window, etc.
                    pass
                return True
        
        return False

# Example usage and demonstration
def main():
    # Initialize auth server
    auth_server = AuthServer(secret_key="your-256-bit-secret-key-here")
    
    # 1. Register entities (humans and machines)
    
    # Human users
    alice = Entity(
        id="user:alice",
        name="Alice Smith",
        type=EntityType.HUMAN,
        groups={"group:developers", "group:project-x"},
        attributes={"department": "engineering", "clearance": "confidential"}
    )
    
    bob = Entity(
        id="user:bob",
        name="Bob Johnson",
        type=EntityType.HUMAN,
        groups={"group:operators", "group:project-x"},
        attributes={"department": "operations", "clearance": "secret"}
    )
    
    # Machine entities
    build_server = Entity(
        id="machine:build-server-01",
        name="Build Server 01",
        type=EntityType.MACHINE,
        groups={"group:ci-cd", "group:build-agents"},
        attributes={"environment": "production", "region": "us-east"}
    )
    
    # Register all entities
    for entity in [alice, bob, build_server]:
        auth_server.register_entity(entity)
    
    # 2. Set up permissions
    
    # Project X permissions for developers
    auth_server.add_permission(
        "group:developers",
        Permission(resource="project-x/code", action="read")
    )
    auth_server.add_permission(
        "group:developers",
        Permission(resource="project-x/code", action="write")
    )
    
    # Operations permissions
    auth_server.add_permission(
        "group:operators",
        Permission(
            resource="project-x/deployments",
            action="execute",
            constraints={"environment": "production", "require_approval": True}
        )
    )
    
    # CI/CD machine permissions
    auth_server.add_permission(
        "group:ci-cd",
        Permission(resource="project-x/build", action="execute")
    )
    
    # 3. Add relationships
    
    # Alice manages the build server
    auth_server.add_relation(
        "user:alice",
        RelationType.MANAGES,
        "machine:build-server-01"
    )
    
    # Bob owns project X
    auth_server.add_relation(
        "user:bob",
        RelationType.OWNS,
        "project-x"
    )
    
    # 4. Authentication phase
    print("=== AUTHENTICATION PHASE ===")
    
    # Alice authenticates
    alice_entity = auth_server.authenticate("user:alice")
    print(f"Alice authenticated: {alice_entity.name if alice_entity else 'Failed'}")
    
    # Build server authenticates
    build_entity = auth_server.authenticate("machine:build-server-01")
    print(f"Build server authenticated: {build_entity.name if build_entity else 'Failed'}")
    
    # Bob authenticates
    bob_entity = auth_server.authenticate("user:bob")
    print(f"Bob authenticated: {bob_entity.name if bob_entity else 'Failed'}")
    
    print("\n=== AUTHORIZATION PHASE ===")
    
    # 5. Get authorization permits
    alice_permit = auth_server.get_authorization_permit(alice_entity)
    bob_permit = auth_server.get_authorization_permit(bob_entity)
    build_permit = auth_server.get_authorization_permit(build_entity)
    
    # 6. Display permits
    print("\nAlice's Permit:")
    print(f"  Subject: {alice_permit.subject_id}")
    print(f"  Subject Type: {alice_permit.subject_type.value}")
    print(f"  Groups: {alice_permit.groups}")
    print(f"  Permissions: {len(alice_permit.permissions)}")
    for perm in alice_permit.permissions:
        print(f"    - {perm.resource}: {perm.action}")
    print(f"  Relations: {alice_permit.relations}")
    print(f"  Issued: {datetime.fromtimestamp(alice_permit.issued_at)}")
    print(f"  Expires: {datetime.fromtimestamp(alice_permit.expires_at)}")
    print(f"  Signature: {alice_permit.signature[:16]}...")
    
    print("\nBob's Permit:")
    print(f"  Subject: {bob_permit.subject_id}")
    print(f"  Subject Type: {bob_permit.subject_type.value}")
    print(f"  Groups: {bob_permit.groups}")
    print(f"  Permissions: {len(bob_permit.permissions)}")
    for perm in bob_permit.permissions:
        print(f"    - {perm.resource}: {perm.action}")
    
    print("\nBuild Server's Permit:")
    print(f"  Subject: {build_permit.subject_id}")
    print(f"  Subject Type: {build_permit.subject_type.value}")
    print(f"  Groups: {build_permit.groups}")
    print(f"  Permissions: {len(build_permit.permissions)}")
    for perm in build_permit.permissions:
        print(f"    - {perm.resource}: {perm.action}")
    
    # 7. Access checks
    print("\n=== ACCESS CHECKS ===")
    
    # Check Alice's access
    print(f"Alice can read code: {auth_server.check_access(alice_permit, 'project-x/code', 'read')}")
    print(f"Alice can write code: {auth_server.check_access(alice_permit, 'project-x/code', 'write')}")
    print(f"Alice can execute deployments: {auth_server.check_access(alice_permit, 'project-x/deployments', 'execute')}")
    
    # Check Bob's access
    print(f"\nBob can execute deployments: {auth_server.check_access(bob_permit, 'project-x/deployments', 'execute')}")
    
    # Check Build Server's access
    print(f"Build server can execute builds: {auth_server.check_access(build_permit, 'project-x/build', 'execute')}")
    
    # 8. Verify permit integrity
    print("\n=== PERMIT VERIFICATION ===")
    
    # Valid permit
    is_valid = auth_server.verify_permit(alice_permit)
    print(f"Alice's permit valid: {is_valid}")
    
    # Tampered permit (modify signature)
    original_signature = alice_permit.signature
    alice_permit.signature = "tampered"
    is_valid = auth_server.verify_permit(alice_permit)
    print(f"Tampered permit valid: {is_valid}")
    
    # Restore signature
    alice_permit.signature = original_signature
    
    # 9. Example of machine-to-machine authorization
    print("\n=== MACHINE WORKFLOW ===")
    
    # Build server requests to execute a build
    if auth_server.check_access(build_permit, "project-x/build", "execute"):
        print("✅ Build server authorized to execute build")
        
        # The build server can then request a scoped permit for specific operations
        scoped_permit = Permit(
            subject_id=build_permit.subject_id,
            subject_type=build_permit.subject_type,
            permissions=[Permission(resource="project-x/build/123", action="execute")],
            groups=build_permit.groups,
            relations=build_permit.relations,
            issued_at=int(time.time()),
            expires_at=int(time.time() + 3600),  # 1 hour
            signature=""
        )
        scoped_permit.signature = auth_server.signer.sign_permit(scoped_permit)
        print(f"  Scoped permit issued for build #123")
        print(f"  Scoped permit expires: {datetime.fromtimestamp(scoped_permit.expires_at)}")
    else:
        print("❌ Build server not authorized")
    
    # 10. Example of permit as JWT-like token (base64 encoded)
    print("\n=== PERMIT AS TOKEN ===")
    permit_json = json.dumps(alice_permit.to_dict(), cls=PermitEncoder)
    permit_token = base64.b64encode(permit_json.encode()).decode()
    print(f"Alice's permit as token (first 50 chars): {permit_token[:50]}...")

if __name__ == "__main__":
    main()

"""
Authentication of both human and machine entities
Issuance of signed permits with expiration
Group-based permissions
Relationship tracking
Access control checks
Permit verification and tamper detection
Machine workflow examples   


 === AUTHENTICATION PHASE ===
Alice authenticated: Alice Smith
Build server authenticated: Build Server 01
Bob authenticated: Bob Johnson

=== AUTHORIZATION PHASE ===

Alice's Permit:
  Subject: user:alice
  Subject Type: human
  Groups: ['group:developers', 'group:project-x']
  Permissions: 2
    - project-x/code: read
    - project-x/code: write
  Relations: [{'type': 'member_of', 'target': 'group:group:developers'}, {'type': 'member_of', 'target': 'group:group:project-x'}, {'type': 'manages', 'target': 'machine:build-server-01'}]
  Issued: 2026-03-12 17:53:07
  Expires: 2026-03-13 17:53:07
  Signature: ab455efc5503bf6a...

Bob's Permit:
  Subject: user:bob
  Subject Type: human
  Groups: ['group:operators', 'group:project-x']
  Permissions: 1
    - project-x/deployments: execute

Build Server's Permit:
  Subject: machine:build-server-01
  Subject Type: machine
  Groups: ['group:ci-cd', 'group:build-agents']
  Permissions: 1
    - project-x/build: execute

=== ACCESS CHECKS ===
Alice can read code: True
Alice can write code: True
Alice can execute deployments: False

Bob can execute deployments: True
Build server can execute builds: True

=== PERMIT VERIFICATION ===
Alice's permit valid: True
Tampered permit valid: False

=== MACHINE WORKFLOW ===
✅ Build server authorized to execute build
  Scoped permit issued for build #123
  Scoped permit expires: 2026-03-12 18:53:07

=== PERMIT AS TOKEN ===
Alice's permit as token (first 50 chars): eyJzdWJqZWN0X2lkIjogInVzZXI6YWxpY2UiLCAic3ViamVjdF...


"""

