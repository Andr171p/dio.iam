import unittest
from dataclasses import replace
from uuid import uuid4

from dios_iam import Bot, Member, Service, User


class AuthTests(unittest.TestCase):
    def test_independent_memberships(self):
        user = User(id=uuid4(), client_id="messenger", scopes=frozenset())
        member = Member(organization_id=uuid4(), membership_id=uuid4())
        work = replace(user, member=member)
        self.assertIsNone(user.member)
        self.assertEqual(work.id, user.id)
        self.assertEqual(work.member, member)

    def test_bot_is_bound_to_an_installation(self):
        bot = Bot(
            id=uuid4(),
            client_id="alerts",
            scopes=frozenset({"messages.send"}),
            organization_id=uuid4(),
            installation_id=uuid4(),
        )
        self.assertNotIsInstance(bot, (User, Service))
        with self.assertRaises(TypeError):
            Bot(id=bot.id, client_id=bot.client_id, scopes=bot.scopes, organization_id=bot.organization_id)
