import graphene
from lingvodoc.schema.gql_holders import (
    IdHolder,
    Name,
    fetch_object,
    client_id_check, ResponseError, LingvodocID)
from lingvodoc.models import (
    DBSession,
    BaseGroup as dbBaseGroup,
    Group as dbGroup,
    User as dbUser,
    Client as dbClient)
from lingvodoc.schema.gql_holders import (
    LingvodocObjectType,
    CreatedAt,
)

from lingvodoc.schema.gql_user import User
from lingvodoc.permissions import grant_user_permission


class BaseGroup(LingvodocObjectType):  # tested
    """
     #created_at          | timestamp without time zone | NOT NULL
     #id                  | bigint                      | NOT NULL
     #dictionary_default  | boolean                     | NOT NULL
     #perspective_default | boolean                     | NOT NULL
     #name                | text                        | NOT NULL
     #subject             | text                        | NOT NULL
     #action              | text                        | NOT NULL

    query myQuery {
      all_basegroups {
        id
        created_at
        action
        name
        subject
        dictionary_default
        perspective_default
      }
    }

    """
    dbType = dbBaseGroup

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



# CreateBasegroup mutation removed in Keto Chunk 8 dead-code sweep: zero
# callers; basegroups are defined in namespaces.ts loaded at Keto daemon
# startup (no runtime "create a basegroup" path in the Keto model).


class AddUserToBasegroup(graphene.Mutation):
    class Arguments:
        user_id = graphene.Int(required=True)
        basegroup_name = graphene.String(required=True)

    # Result object

    triumph = graphene.Boolean()
    basegroup = graphene.Field(BaseGroup)
    user = graphene.Field(User)
    """
    example:
    mutation awd{
        create_basegroup(name:"Can use master of etymologies" subject:"master of etymologies", action:"use"){
            basegroup{
                subject
                action
                id
            }
            triumph
        }

    }
    """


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

        # Chunk 11.8 refactor 2026-04-26: BASEGROUP_NAMES_REVERSE constant
        # lookup replaces dbBaseGroup.filter(name=...).first() — the only
        # callsite-visible attributes used downstream were .subject and
        # .action (both in BASEGROUP_NAMES_REVERSE), plus .name in the
        # response object (constructed below from the static map). No
        # need to flow a BaseGroup ORM instance.
        from lingvodoc.permissions import (
            BASEGROUP_NAMES_REVERSE, grant_user_permission_by_pair)
        pair = BASEGROUP_NAMES_REVERSE.get(basegroup_name)
        if pair is None:
            raise ResponseError(message="Basegroup with such name doesn`t exists")
        namespace, action = pair

        # Chunk 8 thin-wrapper refactor: grant the wildcard group
        # (subject_override=True) for this basegroup. Chunk 11.8 routes
        # via grant_user_permission_by_pair instead of via a BaseGroup
        # instance lookup.
        grant_user_permission_by_pair(
            db_user, namespace, action, subject_override=True)

        # Construct response objects without flowing a BaseGroup ORM instance.
        # The GraphQL BaseGroup type wraps a dbBaseGroup instance; here we
        # do a focused lookup by (subject, action) just to satisfy the
        # response shape. This SQL access becomes a no-op in Chunk 12 when
        # the BaseGroup table + this GraphQL type are deleted.
        db_basegroup = (
            DBSession.query(dbBaseGroup)
            .filter_by(subject=namespace, action=action)
            .first())
        gql_basegroup = BaseGroup()
        gql_basegroup.dbObject = db_basegroup

        gql_user = User()
        gql_user.dbObject = db_user

        return AddUserToBasegroup(triumph=True, basegroup=gql_basegroup, user=gql_user)

