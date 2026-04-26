import graphene
from lingvodoc.schema.gql_holders import (
    IdHolder,
    Name,
    fetch_object,
    client_id_check, ResponseError, LingvodocID)
from lingvodoc.models import (
    DBSession,
    User as dbUser,
    Client as dbClient)
from lingvodoc.schema.gql_holders import (
    LingvodocObjectType,
    CreatedAt,
)

from lingvodoc.schema.gql_user import User


# Chunk 12: BaseGroup ORM class deleted. The GraphQL `BaseGroup` type +
# `all_basegroups` query are kept for FE backward-compatibility, but
# their backing data is now synthesized from the static catalog
# (permissions.BASEGROUP_NAMES + DICTIONARY_DEFAULTS + PERSPECTIVE_DEFAULTS
# + ROLE_CATALOG) rather than read from the SQL `basegroup` table.
# `created_at` is reported as 0 (epoch) — never had a meaningful value
# for the static role definitions anyway.


class _BaseGroupRow:
    """Synthetic stand-in for the deleted BaseGroup ORM row. Used by the
    GraphQL BaseGroup resolver to feed dbObject-shaped accessors."""

    __slots__ = ('id', 'name', 'subject', 'action', 'dictionary_default',
                 'perspective_default', 'created_at')

    def __init__(self, subject, action):
        # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
        from lingvodoc.permissions import (
            ROLE_CATALOG, BASEGROUP_NAMES,
            DICTIONARY_DEFAULTS, PERSPECTIVE_DEFAULTS)
        self.subject = subject
        self.action = action
        self.name = BASEGROUP_NAMES.get((subject, action), '')
        self.id = ROLE_CATALOG.get(f'{subject}_{action}', 0)
        self.dictionary_default = (subject, action) in DICTIONARY_DEFAULTS
        self.perspective_default = (subject, action) in PERSPECTIVE_DEFAULTS
        self.created_at = 0


class BaseGroup(LingvodocObjectType):
    """
    Backed by a synthetic _BaseGroupRow post-Chunk-12 (no SQL basegroup
    table); fields read from static catalog.

    query myQuery {
      all_basegroups {
        id
        action
        name
        subject
        dictionary_default
        perspective_default
      }
    }
    """
    perspective_default = graphene.Boolean()
    dictionary_default = graphene.Boolean()
    subject = graphene.String()
    action = graphene.String()
    name = graphene.String()

    class Meta:
        interfaces = (IdHolder, CreatedAt, Name)

    @fetch_object("perspective_default")
    def resolve_perspective_default(self, info):
        return self.dbObject.perspective_default

    @fetch_object("dictionary_default")
    def resolve_dictionary_default(self, info):
        return self.dbObject.dictionary_default

    @fetch_object("subject")
    def resolve_subject(self, info):
        return self.dbObject.subject

    @fetch_object("action")
    def resolve_action(self, info):
        return self.dbObject.action


# CreateBasegroup mutation removed in Keto Chunk 8 dead-code sweep.


class AddUserToBasegroup(graphene.Mutation):
    class Arguments:
        user_id = graphene.Int(required=True)
        basegroup_name = graphene.String(required=True)

    triumph = graphene.Boolean()
    basegroup = graphene.Field(BaseGroup)
    user = graphene.Field(User)

    @staticmethod
    @client_id_check()
    def mutate(root, info, **args):
        user_id = args.get('user_id')
        basegroup_name = args.get('basegroup_name')
        client_id = info.context.get('client_id')
        req_user = dbClient.get_user_by_client_id(client_id)
        if req_user.id != 1:
            raise ResponseError(message="Permission Denied")

        db_user = DBSession.query(dbUser).filter(dbUser.id == user_id).first()

        # Chunk 11.8 refactor: BASEGROUP_NAMES_REVERSE constant lookup
        # replaces dbBaseGroup.filter(name=...).first().
        # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
        from lingvodoc.permissions import (
            BASEGROUP_NAMES_REVERSE, grant_user_permission_by_pair)
        pair = BASEGROUP_NAMES_REVERSE.get(basegroup_name)
        if pair is None:
            raise ResponseError(message="Basegroup with such name doesn`t exists")
        namespace, action = pair

        grant_user_permission_by_pair(
            db_user, namespace, action, subject_override=True)

        # Construct response with a synthetic _BaseGroupRow (no SQL table).
        gql_basegroup = BaseGroup()
        gql_basegroup.dbObject = _BaseGroupRow(namespace, action)

        gql_user = User()
        gql_user.dbObject = db_user

        return AddUserToBasegroup(triumph=True, basegroup=gql_basegroup, user=gql_user)
