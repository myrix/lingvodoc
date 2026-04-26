__author__ = 'alexander'

from lingvodoc.exceptions import CommonException
from lingvodoc.models import (
    Client,
    DBSession,
    Organization,
    User
)
from lingvodoc.views.v2.utils import (
    get_user_by_client_id
)

from pyramid.httpexceptions import (
    HTTPBadRequest,
    HTTPConflict,
    HTTPFound,
    HTTPInternalServerError,
    HTTPNotFound,
    HTTPOk
)
from pyramid.renderers import render_to_response
from pyramid.request import Request
from pyramid.response import Response
from pyramid.security import authenticated_userid
from pyramid.view import view_config

from sqlalchemy.exc import IntegrityError

import logging

log = logging.getLogger(__name__)
from lingvodoc.permissions import (
    add_user_to_organization,
    remove_user_from_organization,
    revoke_user_permission,
)


@view_config(route_name='organizations', renderer='templates/organizations.pt', request_method='GET')
def organizations_get(request):
    client_id = authenticated_userid(request)
    user = get_user_by_client_id(client_id)
    if user is None:
        response = Response()
        return HTTPFound(location=request.route_url('login'), headers=response.headers)
    variables = {'client_id': client_id, 'user': user }
    return render_to_response('templates/organizations.pt', variables, request=request)


@view_config(route_name='organization_list', renderer='json', request_method='GET')
def view_organization_list(request):  # TODO: test
    response = dict()
    organizations = []
    for organization in DBSession.query(Organization).filter_by(marked_for_deletion=False).all():
        path = request.route_url('organization',
                                 organization_id=organization.id)
        subreq = Request.blank(path)
        subreq.method = 'GET'
        subreq.headers = request.headers
        resp = request.invoke_subrequest(subreq)
        answ = dict()
        answ = resp.json
        answ['organization_id'] = organization.id
        organizations += [answ]
    response['organizations'] = organizations
    request.response.status = HTTPOk.code
    return response


@view_config(route_name='create_organization', renderer='json', request_method='POST')
def create_organization(request):  # TODO: test
    try:

        variables = {'auth': request.authenticated_userid}
        req = request.json_body
        name = req['name']
        about = req['about']
        client = DBSession.query(Client).filter_by(id=variables['auth']).first()
        if not client:
            raise KeyError("Invalid client id (not registered on server). Try to logout and then login.")
        user = DBSession.query(User).filter_by(id=client.user_id).first()
        if not user:
            raise CommonException("This client id is orphaned. Try to logout and then login once more.")

        organization = Organization(name=name,
                                    about=about)
        # add_user_to_organization idempotent; guard dropped.
        add_user_to_organization(user, organization)
        DBSession.add(organization)
        DBSession.flush()
        # Chunk 11.5: encapsulated. Preserves pre-refactor behavior of
        # granting ALL 4 organization-namespace basegroups scoped to this
        # org. (GraphQL's CreateOrganization uses ORGANIZATION_DEFAULTS
        # which is just ('organization', 'edit') — the REST asymmetry
        # pre-dates this refactor and is preserved as-is.)
        # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
        from lingvodoc.permissions import grant_default_permissions
        # ('organization', 'members') removed 2026-04-26: org membership
        # is SQL-only post-revert decision (rationale.md "Org-membership:
        # revert to SQL"); also was a no-op under any mode since no
        # BaseGroup exists for (subject='organization', action='members').
        grant_default_permissions(
            users=[user],
            subject_id=organization.id,
            defaults=(
                ('organization', 'approve'),
                ('organization', 'create'),
                ('organization', 'edit'),
            ),
        )
        request.response.status = HTTPOk.code
        return {'organization_id': organization.id}
    except KeyError as e:
        request.response.status = HTTPBadRequest.code
        return {'error': str(e)}

    except IntegrityError as e:
        request.response.status = HTTPInternalServerError.code
        return {'error': str(e)}

    except CommonException as e:
        request.response.status = HTTPConflict.code
        return {'error': str(e)}


@view_config(route_name='organization', renderer='json', request_method='GET')
def view_organization(request):  # TODO: test
    response = dict()
    organization_id = request.matchdict.get('organization_id')
    organization = DBSession.query(Organization).filter_by(id=organization_id).first()
    if organization:
        if not organization.marked_for_deletion:
            response['name'] = organization.name
            response['about'] = organization.about
            users = []
            for user in organization.users:
                users += [user.id]
            response['users'] = users
            additional_metadata = organization.additional_metadata
            if additional_metadata is None:
                additional_metadata = dict()
            response['additional_metadata'] = additional_metadata
            admins = list()
            if additional_metadata.get('admins'):
                admins = additional_metadata['admins']
            response['admin'] = admins
            request.response.status = HTTPOk.code
            return response
    request.response.status = HTTPNotFound.code
    return {'error': str("No such organization in the system")}


@view_config(route_name='organization', renderer='json', request_method='PUT')
def edit_organization(request):  # TODO: test
    try:
        DBSession.execute("LOCK TABLE user_to_organization_association IN EXCLUSIVE MODE;")
        response = dict()
        organization_id = request.matchdict.get('organization_id')
        organization = DBSession.query(Organization).filter_by(id=organization_id).first()

        variables = {'auth': request.authenticated_userid}
        client = DBSession.query(Client).filter_by(id=variables['auth']).first()
        if not client:
            raise KeyError("Invalid client id (not registered on server). Try to logout and then login.")
        creator = DBSession.query(User).filter_by(id=client.user_id).first()
        if not creator:
            raise CommonException("This client id is orphaned. Try to logout and then login once more.")
        if organization:
            if not organization.marked_for_deletion:
                req = request.json_body
                # Chunk 11.8 refactor 2026-04-26: BaseGroup enumeration +
                # per-Group dispatch replaced with grant_default_permissions /
                # revoke_default_permissions over ORGANIZATION_MEMBERSHIP_DEFAULTS
                # (the 3 organization-namespace basegroup pairs:
                # approve/create/edit). Membership write
                # (add/remove_user_to_organization) routes to SQL only post
                # 2026-04-26 org-membership-revert decision.
                # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
                from lingvodoc.permissions import (
                    grant_default_permissions, revoke_default_permissions,
                    ORGANIZATION_MEMBERSHIP_DEFAULTS,
                )
                if 'add_users' in req:
                    for user_id in req['add_users']:
                        user = DBSession.query(User).filter_by(id=user_id).first()
                        # Preserve the gated-add shape: only re-grant perms if
                        # not already a member.
                        if user not in organization.users:
                            add_user_to_organization(user, organization)
                            grant_default_permissions(
                                users=[user],
                                subject_id=organization.id,
                                defaults=ORGANIZATION_MEMBERSHIP_DEFAULTS,
                            )
                if 'delete_users' in req:
                    for user_id in req['delete_users']:
                        if user_id == creator.id:
                            raise CommonException("You shouldn't delete yourself")
                        user = DBSession.query(User).filter_by(id=user_id).first()
                        if user in organization.users:
                            remove_user_from_organization(user, organization)
                            revoke_default_permissions(
                                users=[user],
                                subject_id=organization.id,
                                defaults=ORGANIZATION_MEMBERSHIP_DEFAULTS,
                            )
                if 'name' in req:
                    organization.name = req['name']
                if 'about' in req:
                    organization.about = req['about']
                request.response.status = HTTPOk.code
                return response

        request.response.status = HTTPNotFound.code
        return {'error': str("No such organization in the system")}
    except KeyError as e:
        request.response.status = HTTPBadRequest.code
        return {'error': str(e)}


@view_config(route_name='organization', renderer='json', request_method='DELETE')
def delete_organization(request):  # TODO: test
    response = dict()
    organization_id = request.matchdict.get('organization_id')
    organization = DBSession.query(Organization).filter_by(id=organization_id).first()
    if organization:
        if not organization.marked_for_deletion:
            organization.marked_for_deletion = True
            request.response.status = HTTPOk.code
            return response
    request.response.status = HTTPNotFound.code
    return {'error': str("No such organization in the system")}
