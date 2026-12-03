from uuid import uuid4

from app.commands.seed import _seed_dummy_data, _sync_postgres_id_sequences
from app.core.security import verify_password
from app.core.perm_names import (
    ROLE_ADMIN,
    ROLE_CLUB_MEMBER,
    ROLE_CLUB_MODERATOR,
    ROLE_USER,
)
from app.models.episodes import Episodes
from app.models.podclub_members import PodClubMembers
from app.models.podclubs import PodClubs
from app.models.podcasts import Podcasts
from app.models.roles import Roles
from app.models.users import Users


def test_dummy_seed_creates_platform_and_club_role_examples(
    db_session, seeded_core
):
    roles = {
        name: db_session.get(Roles, role_id)
        for name, role_id in seeded_core.items()
    }
    existing_demo_admin = (
        db_session.query(Users)
        .filter_by(username="demo_admin")
        .one_or_none()
    )
    if existing_demo_admin is None:
        db_session.add(
            Users(
                username="demo_admin",
                email="demo_admin@podclub.io",
                password_hash="old-hash",
                role_id=roles[ROLE_USER].id,
            )
        )
    else:
        existing_demo_admin.role_id = roles[ROLE_USER].id
    db_session.flush()

    _seed_dummy_data(db_session, roles)
    original_counts = {
        model: db_session.query(model).count()
        for model in (Users, PodClubs, PodClubMembers, Podcasts, Episodes)
    }
    _seed_dummy_data(db_session, roles)
    assert {
        model: db_session.query(model).count()
        for model in original_counts
    } == original_counts

    demo_admin = (
        db_session.query(Users)
        .filter_by(email="demo_admin@podclub.io")
        .one()
    )
    assert demo_admin.role.name == ROLE_ADMIN
    assert verify_password("Password123!", demo_admin.password_hash)

    alice = db_session.query(Users).filter_by(username="alice").one()
    bob = db_session.query(Users).filter_by(username="bob").one()
    dave = db_session.query(Users).filter_by(username="dave").one()
    demo_club = (
        db_session.query(PodClubs)
        .filter_by(name="PodClub Demo One")
        .one()
    )

    assert demo_club.owner_id == alice.id
    bob_membership = (
        db_session.query(PodClubMembers)
        .filter_by(podclub_id=demo_club.id, user_id=bob.id)
        .one()
    )
    dave_membership = (
        db_session.query(PodClubMembers)
        .filter_by(podclub_id=demo_club.id, user_id=dave.id)
        .one()
    )
    assert bob_membership.role_id == roles[ROLE_CLUB_MODERATOR].id
    assert dave_membership.role_id == roles[ROLE_CLUB_MEMBER].id


def test_seed_advances_user_id_sequence_past_existing_ids(db_session):
    current_max = db_session.query(Users.id).order_by(Users.id.desc()).first()
    explicit_id = (current_max[0] if current_max else 0) + 100
    suffix = uuid4().hex
    db_session.add(
        Users(
            id=explicit_id,
            username=f"seeded_{suffix}",
            email=f"seeded_{suffix}@podclub.io",
            password_hash="test-hash",
        )
    )
    db_session.flush()

    _sync_postgres_id_sequences(db_session)

    next_user = Users(
        username=f"generated_{suffix}",
        email=f"generated_{suffix}@podclub.io",
        password_hash="test-hash",
    )
    db_session.add(next_user)
    db_session.flush()
    assert next_user.id > explicit_id
