import unittest
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from src.iam.application.oauth.dtos import AuthorizationCode
from src.iam.domain.identity.models import User
from src.organizations.application.queries import active_member
from src.organizations.domain.models import Membership, Organization
from src.organizations.domain.types import MembershipStatus, OrganizationStatus
from src.organizations.public import Member


class MembershipTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(UTC)
        self.user = User()
        self.org = Organization(name="Example", slug="example")
        self.membership = Membership(user_id=self.user.id, organization_id=self.org.id)

    def current(self):
        return active_member(self.org, self.membership, user_id=self.user.id, now=self.now)

    def test_wrong_user_or_organization(self):
        self.membership.user_id = uuid4()
        self.assertIsNone(self.current())
        self.membership.user_id = self.user.id
        self.membership.organization_id = uuid4()
        self.assertIsNone(self.current())

    def test_expiry(self):
        self.membership.expires_at = self.now + timedelta(seconds=1)
        self.assertEqual(self.current(), Member(self.org.id, self.membership.id))
        self.now = self.membership.expires_at
        self.assertIsNone(self.current())

    def test_inactive_membership(self):
        for status in (MembershipStatus.SUSPENDED, MembershipStatus.REVOKED, MembershipStatus.LEFT):
            with self.subTest(status=status):
                self.membership.status = status
                self.assertIsNone(self.current())

    def test_inactive_organization(self):
        self.org.status = OrganizationStatus.SUSPENDED
        self.assertIsNone(self.current())

    def test_personal_and_organization_codes_round_trip(self):
        for member in (None, Member(self.org.id, self.membership.id)):
            with self.subTest(member=member):
                code = AuthorizationCode(
                    user_id=self.user.id,
                    session_id=uuid4(),
                    client_id="messenger",
                    redirect_uri="https://messenger.example/callback",
                    code_challenge="A" * 43,
                    audience="https://messenger.example/api",
                    scopes=frozenset({"messages.read"}),
                    context=member,
                )
                restored = AuthorizationCode.model_validate_json(code.model_dump_json())
                self.assertEqual(restored.context, member)
