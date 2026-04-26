__author__ = 'alexander'

import collections
import copy
import logging
import traceback

from lingvodoc.exceptions import CommonException
from lingvodoc.models import (
    BaseGroup,
    Client,
    DBSession,
    Dictionary,
    DictionaryPerspective,
    DictionaryPerspectiveToField,
    Group,
    Language,
    LexicalEntry,
    Organization,
    User,
    TranslationAtom,
    TranslationGist,
    categories,
    Entity,
    ObjectTOC,
    Grant
)
from sqlalchemy.orm.attributes import flag_modified

from lingvodoc.views.v2.utils import (
    all_languages,
    cache_clients,
    check_for_client,
    get_user_by_client_id,
    group_by_languages,
    group_by_organizations,
    user_counter
)
from lingvodoc.utils.verification import check_client_id

from pyramid.httpexceptions import (
    HTTPBadRequest,
    HTTPConflict,
    HTTPForbidden,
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

import sqlalchemy
from sqlalchemy import (
    func,
    and_,
    or_,
    tuple_
)
from sqlalchemy.exc import IntegrityError

import datetime
import json
from lingvodoc.utils.creation import add_user_to_group
from lingvodoc.permissions import revoke_user_permission
from lingvodoc.views.v2.utils import unimplemented
from lingvodoc.views.v2.delete import real_delete_dictionary
from pdb import set_trace

from lingvodoc.cache.caching import CACHE


# Setting up logging.
log = logging.getLogger(__name__)


@view_config(route_name='create_dictionary', renderer='json', request_method='POST')
def create_dictionary(request):  # tested & in docs
    try:

        variables = {'auth': request.authenticated_userid}
        try:
            req = request.json_body
        except AttributeError:
            request.response.status = HTTPBadRequest.code
            return {'error': "invalid json"}
        except ValueError:
            request.response.status = HTTPBadRequest.code
            return {'error': "invalid json"}
        parent_client_id = req['parent_client_id']
        parent_object_id = req['parent_object_id']
        object_id = req.get('object_id', None)
        translation_gist_client_id = req['translation_gist_client_id']
        translation_gist_object_id = req['translation_gist_object_id']
        client = DBSession.query(Client).filter_by(id=variables['auth']).first()
        if not client:
            raise KeyError("Invalid client id (not registered on server). Try to logout and then login.")
        user = DBSession.query(User).filter_by(id=client.user_id).first()
        if not user:
            raise CommonException("This client id is orphaned. Try to logout and then login once more.")

        client_id = variables['auth']
        if 'client_id' in req:
            if check_client_id(authenticated = client.id, client_id=req['client_id']) or user.id == 1:
                client_id = req['client_id']
            else:
                request.response.status_code = HTTPBadRequest
                return {'error': 'client_id from another user'}

        parent = DBSession.query(Language).filter_by(client_id=parent_client_id, object_id=parent_object_id).first()
        additional_metadata = req.get('additional_metadata', None)

        subreq = Request.blank('/translation_service_search')
        subreq.method = 'POST'
        subreq.headers = request.headers
        subreq.json = {"searchstring": "WiP"}
        headers = {'Cookie': request.headers['Cookie']}
        subreq.headers = headers

        resp = request.invoke_subrequest(subreq)
        # set_trace()
        if 'error' not in resp.json:
            state_translation_gist_object_id, state_translation_gist_client_id = resp.json['object_id'], resp.json['client_id']
        else:
            raise KeyError("Something wrong with the base", resp.json['error'])

        dictionary = Dictionary(client_id=client_id,
                                object_id=object_id,
                                state_translation_gist_object_id=state_translation_gist_object_id,
                                state_translation_gist_client_id=state_translation_gist_client_id,
                                parent=parent,
                                translation_gist_client_id=translation_gist_client_id,
                                translation_gist_object_id=translation_gist_object_id)
        if additional_metadata:
            dictionary.additional_metadata=additional_metadata
        if req.get('category'):
            if req['category'] == 'lingvodoc.ispras.ru/corpora':
                dictionary.category = 1  # this is really wrong
        DBSession.add(dictionary)
        DBSession.flush()
        if not object_id:
            # Chunk 11.5: encapsulated default-permissions-on-create, matching
            # utils/creation.py:create_dbdictionary. Prior direct Group +
            # add_user_to_group pattern was the suspected source of post-shadow
            # drift on dictionaries created via REST (as opposed to GraphQL's
            # CreateDictionary mutation, which went through utils/creation.py).
            from lingvodoc.permissions import (
                grant_default_permissions, DICTIONARY_DEFAULTS)
            grant_default_permissions(
                users=[user],
                subject_id=(dictionary.client_id, dictionary.object_id),
                defaults=DICTIONARY_DEFAULTS,
            )
        request.response.status = HTTPOk.code
        return {'object_id': dictionary.object_id,
                'client_id': dictionary.client_id}
    except KeyError as e:
        request.response.status = HTTPBadRequest.code
        return {'error': str(e)}

    except IntegrityError as e:
        request.response.status = HTTPInternalServerError.code
        return {'error': str(e)}

    except CommonException as e:
        request.response.status = HTTPConflict.code
        return {'error': str(e)}


@view_config(route_name='dictionary', renderer='json', request_method='GET')  # Authors -- names of users, who can edit?
def view_dictionary(request):  # tested & in docs
    response = dict()
    client_id = request.matchdict.get('client_id')
    object_id = request.matchdict.get('object_id')
    dictionary = DBSession.query(Dictionary).filter_by(client_id=client_id, object_id=object_id).first()
    if dictionary and not dictionary.marked_for_deletion:
        response['parent_client_id'] = dictionary.parent_client_id
        response['parent_object_id'] = dictionary.parent_object_id
        response['translation_gist_client_id'] = dictionary.translation_gist_client_id
        response['translation_gist_object_id'] = dictionary.translation_gist_object_id
        response['client_id'] = dictionary.client_id
        response['object_id'] = dictionary.object_id
        response['state_translation_gist_client_id'] = dictionary.state_translation_gist_client_id
        response['state_translation_gist_object_id'] = dictionary.state_translation_gist_object_id
        if dictionary.additional_metadata:
            response['additional_metadata'] = dictionary.additional_metadata
        response['category'] = categories.get(dictionary.category)
        response['created_at'] = dictionary.created_at
        response['domain'] = dictionary.domain
        response['marked_for_deletion'] = dictionary.marked_for_deletion
        response['additional_metadata'] = dictionary.additional_metadata
        if request.cookies.get('locale_id'):
            locale_id = request.cookies['locale_id']
        else:
            locale_id = 2
        response['translation'] = dictionary.get_translation(locale_id)
        request.response.status = HTTPOk.code
        return response
    request.response.status = HTTPNotFound.code
    return {'error': str("No such dictionary in the system")}


@view_config(route_name='dictionary', renderer='json', request_method='PUT', permission='edit')
def edit_dictionary(request):  # tested & in docs
    try:
        response = dict()
        client_id = request.matchdict.get('client_id')
        object_id = request.matchdict.get('object_id')
        client = DBSession.query(Client).filter_by(id=request.authenticated_userid).first()
        if not client:
            raise KeyError("Invalid client id (not registered on server). Try to logout and then login.")
        dictionary = DBSession.query(Dictionary).filter_by(client_id=client_id, object_id=object_id).first()
        if dictionary:
            if not dictionary.marked_for_deletion:
                req = request.json_body
                if 'parent_client_id' in req:
                    dictionary.parent_client_id = req['parent_client_id']
                if 'parent_object_id' in req:
                    dictionary.parent_object_id = req['parent_object_id']
                if 'translation_gist_client_id' in req:
                    dictionary.translation_gist_client_id = req['translation_gist_client_id']
                if 'translation_gist_object_id' in req:
                    dictionary.translation_gist_object_id = req['translation_gist_object_id']

                additional_metadata = req.get('additional_metadata')
                if additional_metadata:

                    old_meta = dictionary.additional_metadata
                    old_meta.update(additional_metadata)
                    dictionary.additional_metadata = old_meta
                    flag_modified(dictionary, 'additional_metadata')
                request.response.status = HTTPOk.code
                return response
        request.response.status = HTTPNotFound.code
        return {'error': str("No such dictionary in the system")}
    except KeyError as e:
        request.response.status = HTTPBadRequest.code
        return {'error': str(e)}


@view_config(route_name='dictionary', renderer='json', request_method='DELETE', permission='delete')
def delete_dictionary(request):  # tested & in docs
    response = dict()
    client_id = request.matchdict.get('client_id')
    object_id = request.matchdict.get('object_id')
    dictionary = DBSession.query(Dictionary).filter_by(client_id=client_id, object_id=object_id).first()
    if dictionary:
        if not dictionary.marked_for_deletion:
            dict_id = {'client_id': client_id, 'object_id': object_id}
            for grant in DBSession.query(Grant).all():
                if grant.additional_metadata and grant.additional_metadata.get('participant') and dict_id in grant.additional_metadata['participant']:
                    grant.additional_metadata['participant'].remove(dict_id)
                    flag_modified(grant, 'additional_metadata')

            if 'desktop' in request.registry.settings:
                real_delete_dictionary(dictionary, request.registry.settings)
            else:
                dictionary.marked_for_deletion = True
                objecttoc = DBSession.query(ObjectTOC).filter_by(client_id=dictionary.client_id,
                                                                 object_id=dictionary.object_id).one()
                objecttoc.marked_for_deletion = True
            request.response.status = HTTPOk.code
            return response
    request.response.status = HTTPNotFound.code
    return {'error': str("No such dictionary in the system")}


@view_config(route_name='dictionary_copy', renderer='json')
def dictionary_copy(request):
    """
    Creates copy of a specified dictionary for a specified user.

    Dictionary is specified by URL parameters 'dictionary_client_id' and 'dictionary_object_id', user is
    specified by URL parameter 'user_id'.
    """

    try:

        # Getting dictionary and user identifiers.

        dictionary_cid = int(request.params.get('dictionary_client_id'))
        dictionary_oid = int(request.params.get('dictionary_object_id'))

        user_id = int(request.params.get('user_id'))

        check_deletion = 'check_deletion' in request.params

        log.debug('dictionary_copy {0}/{1} {2}: {3}'.format(
            dictionary_cid, dictionary_oid, user_id, check_deletion))

        # Checking if we are being invoked by an administrator.

        user = Client.get_user_by_client_id(request.authenticated_userid)

        if user is None or user.id != 1:

            log.debug('dictionary_copy {0}/{1} {2}: not an administrator'.format(
                dictionary_cid, dictionary_oid, user_id))

            return {'error': 'Not an administrator.'}

        # Getting dictionary and user info, checking if the dictionary is deleted if required.

        dictionary = DBSession.query(Dictionary).filter_by(
            client_id = dictionary_cid, object_id = dictionary_oid).first()

        user = DBSession.query(User).filter_by(id = user_id).first()

        locale_id = int(request.cookies.get('locale_id') or 2)

        log.debug('dictionary_copy {0}/{1} {2}:'
            '\n  dictionary \'{3}\'\n  user \'{4}\', \'{5}\''.format(
            dictionary_cid, dictionary_oid, user_id,
            dictionary.get_translation(locale_id),
            user.login, user.name))

        if check_deletion and dictionary.marked_for_deletion:

            log.debug('dictionary_copy {0}/{1} {2}: dictionary is deleted'.format(
                dictionary_cid, dictionary_oid, user_id))

            return {'error': 'Dictionary is deleted.'}

        # Getting a new client id for the specified user.

        client = Client(user_id = user_id, is_browser_client = False)

        DBSession.add(client)
        DBSession.flush()

        # Chunk 11.5: BaseGroup name-lookups replaced by permissions.py DEFAULTS
        # constants; direct Group+add_user_to_group pairs in copy_translation +
        # dictionary/perspective copies replaced by grant_default_permissions.
        from lingvodoc.permissions import (
            grant_default_permissions,
            TRANSLATION_GIST_DEFAULTS, TRANSLATION_ATOM_DEFAULTS,
            DICTIONARY_DEFAULTS, PERSPECTIVE_DEFAULTS)

        def copy_translation(translation_gist_cid, translation_gist_oid):
            """
            Copies translation, returns identifier of the copy.
            """

            translation_gist = DBSession.query(TranslationGist).filter_by(
                client_id = translation_gist_cid,
                object_id = translation_gist_oid).first()

            translation_gist_copy = TranslationGist(
                client_id = client.id,
                type = translation_gist.type)

            DBSession.add(translation_gist_copy)

            # Translation-gist copy: dual-write the delete-gist default grant.
            DBSession.flush()
            grant_default_permissions(
                users=[user],
                subject_id=(translation_gist_copy.client_id, translation_gist_copy.object_id),
                defaults=TRANSLATION_GIST_DEFAULTS,
            )

            # Copying translation atoms.

            for translation_atom in DBSession.query(TranslationAtom).filter_by(
                parent_client_id = translation_gist_cid,
                parent_object_id = translation_gist_oid,
                marked_for_deletion = False):

                translation_atom_copy = TranslationAtom(
                    client_id = client.id,
                    parent_client_id = translation_gist_copy.client_id,
                    parent_object_id = translation_gist_copy.object_id,
                    locale_id = translation_atom.locale_id,
                    content = translation_atom.content,
                    additional_metadata = copy.deepcopy(translation_atom.additional_metadata))

                DBSession.add(translation_atom_copy)

                # Translation-atom copy: dual-write the edit-atom default grant.
                grant_default_permissions(
                    users=[user],
                    subject_id=(translation_atom_copy.client_id, translation_atom_copy.object_id),
                    defaults=TRANSLATION_ATOM_DEFAULTS,
                )

            DBSession.flush()

            # Returning identifier of a translation.

            return (translation_gist_copy.client_id, translation_gist_copy.object_id)

        # Copying the dictionary.

        id_id_map = {}

        translation_gist_cid, translation_gist_oid = copy_translation(
            dictionary.translation_gist_client_id,
            dictionary.translation_gist_object_id)

        metadata = copy.deepcopy(dictionary.additional_metadata)

        if not metadata:
            metadata = {'clone_origin': [dictionary_cid, dictionary_oid]}

        else:
            metadata['clone_origin'] = [dictionary_cid, dictionary_oid]

        dictionary_copy = Dictionary(
            client_id = client.id,
            parent_client_id = dictionary.parent_client_id,
            parent_object_id = dictionary.parent_object_id,
            translation_gist_client_id = translation_gist_cid,
            translation_gist_object_id = translation_gist_oid,
            state_translation_gist_client_id = dictionary.state_translation_gist_client_id,
            state_translation_gist_object_id = dictionary.state_translation_gist_object_id,
            marked_for_deletion = dictionary.marked_for_deletion,
            category = dictionary.category,
            domain = dictionary.domain,
            additional_metadata = metadata)

        DBSession.add(dictionary_copy)
        DBSession.flush()

        id_id_map[(dictionary_cid, dictionary_oid)] = \
            (dictionary_copy.client_id, dictionary_copy.object_id)

        # Dictionary copy: dual-write the creator's default dictionary grants.
        grant_default_permissions(
            users=[user],
            subject_id=(dictionary_copy.client_id, dictionary_copy.object_id),
            defaults=DICTIONARY_DEFAULTS,
        )
        DBSession.flush()

        # And now dictionary's perspectives.

        perspective_query = DBSession.query(DictionaryPerspective).filter_by(
            parent_client_id = dictionary_cid,
            parent_object_id = dictionary_oid,
            marked_for_deletion = False)

        perspective_count = 0

        for perspective in perspective_query.all():

            translation_gist_cid, translation_gist_oid = copy_translation(
                perspective.translation_gist_client_id,
                perspective.translation_gist_object_id)

            perspective_copy = DictionaryPerspective(
                client_id = client.id,
                parent_client_id = dictionary_copy.client_id,
                parent_object_id = dictionary_copy.object_id,
                translation_gist_client_id = translation_gist_cid,
                translation_gist_object_id = translation_gist_oid,
                state_translation_gist_client_id = perspective.state_translation_gist_client_id,
                state_translation_gist_object_id = perspective.state_translation_gist_object_id,
                is_template = perspective.is_template,
                import_source = perspective.import_source,
                import_hash = perspective.import_hash,
                additional_metadata = copy.deepcopy(perspective.additional_metadata))

            DBSession.add(perspective_copy)
            DBSession.flush()

            id_id_map[(perspective.client_id, perspective.object_id)] = \
                (perspective_copy.client_id, perspective_copy.object_id)

            # Perspective copy: dual-write the creator's default perspective grants.
            grant_default_permissions(
                users=[user],
                subject_id=(perspective_copy.client_id, perspective_copy.object_id),
                defaults=PERSPECTIVE_DEFAULTS,
            )
            DBSession.flush()

            perspective_count += 1

        log.debug('dictionary_copy {0}/{1} {2}: {3} perspectives'.format(
            dictionary_cid, dictionary_oid, user_id,
            perspective_count))

        def copy_to_field(id_id):
            """
            Copies perspective-field association, recursively copying, if required, associations it
            refers to.
            """

            if id_id not in to_field_dict:
                return id_id

            if id_id in id_id_map:
                return id_id_map[id_id]

            to_field = to_field_dict[id_id]

            parent_cid, parent_oid = id_id_map[
                (to_field.parent_client_id, to_field.parent_object_id)]

            self_cid, self_oid = copy_to_field(
                (to_field.self_client_id, to_field.self_object_id))

            link_id_id = (to_field.link_client_id, to_field.link_object_id)
            link_cid, link_oid = id_id_map.get(link_id_id, link_id_id)

            # Copying perspective-field association.

            to_field_copy = DictionaryPerspectiveToField(
                client_id = client.id,
                parent_client_id = parent_cid,
                parent_object_id = parent_oid,
                self_client_id = self_cid,
                self_object_id = self_oid,
                field_client_id = to_field.field_client_id,
                field_object_id = to_field.field_object_id,
                link_client_id = link_cid,
                link_object_id = link_oid,
                position = to_field.position)

            DBSession.add(to_field_copy)
            DBSession.flush()

            id_id_copy = (to_field_copy.client_id, to_field_copy.object_id)
            id_id_map[id_id] = id_id_copy

            return id_id_copy

        # Copying perspective-field associations, taking care to properly process inter-association
        # references.

        to_field_query = DBSession.query(DictionaryPerspectiveToField).filter(
            DictionaryPerspective.parent_client_id == dictionary_cid,
            DictionaryPerspective.parent_object_id == dictionary_oid,
            DictionaryPerspective.marked_for_deletion == False,
            DictionaryPerspectiveToField.parent_client_id == DictionaryPerspective.client_id,
            DictionaryPerspectiveToField.parent_object_id == DictionaryPerspective.object_id,
            DictionaryPerspectiveToField.marked_for_deletion == False)

        to_field_dict = {
            (to_field.client_id, to_field.object_id): to_field
                for to_field in to_field_query.all()}

        for id_id in to_field_dict.keys():
            copy_to_field(id_id)

        log.debug('dictionary_copy {0}/{1} {2}: {3} perspective-field associations'.format(
            dictionary_cid, dictionary_oid, user_id,
            len(to_field_dict)))

        # Copying lexical entries.

        entry_query = DBSession.query(LexicalEntry).filter(
            DictionaryPerspective.parent_client_id == dictionary_cid,
            DictionaryPerspective.parent_object_id == dictionary_oid,
            DictionaryPerspective.marked_for_deletion == False,
            LexicalEntry.parent_client_id == DictionaryPerspective.client_id,
            LexicalEntry.parent_object_id == DictionaryPerspective.object_id,
            LexicalEntry.marked_for_deletion == False)

        entry_count = 0

        for entry in entry_query.all():

            parent_cid, parent_oid = id_id_map[
                (entry.parent_client_id, entry.parent_object_id)]

            # Copying with proper perspective references.

            entry_copy = LexicalEntry(
                client_id = client.id,
                parent_client_id = parent_cid,
                parent_object_id = parent_oid,
                moved_to = entry.moved_to,
                additional_metadata = copy.deepcopy(entry.additional_metadata))

            DBSession.add(entry_copy)
            DBSession.flush()

            id_id_map[(entry.client_id, entry.object_id)] = \
                (entry_copy.client_id, entry_copy.object_id)

            entry_count += 1

        log.debug('dictionary_copy {0}/{1} {2}: {3} lexical entries'.format(
            dictionary_cid, dictionary_oid, user_id,
            entry_count))

        def copy_entity(id_id):
            """
            Copies entity, recursively copying, if required, entities it refers to.
            """

            if id_id not in entity_dict:
                return id_id

            if id_id in id_id_map:
                return id_id_map[id_id]

            entity = entity_dict[id_id]

            parent_cid, parent_oid = id_id_map[
                (entity.parent_client_id, entity.parent_object_id)]

            self_cid, self_oid = copy_entity(
                (entity.self_client_id, entity.self_object_id))

            link_id_id = (entity.link_client_id, entity.link_object_id)
            link_cid, link_oid = id_id_map.get(link_id_id, link_id_id)

            # Copying entity with its publishing info.

            entity_copy = Entity(
                client_id = client.id,
                parent_client_id = parent_cid,
                parent_object_id = parent_oid,
                self_client_id = self_cid,
                self_object_id = self_oid,
                field_client_id = entity.field_client_id,
                field_object_id = entity.field_object_id,
                link_client_id = link_cid,
                link_object_id = link_oid,
                locale_id = entity.locale_id,
                content = entity.content,
                additional_metadata = copy.deepcopy(entity.additional_metadata))

            entity_copy.publishingentity.published = entity.publishingentity.published
            entity_copy.publishingentity.accepted = entity.publishingentity.accepted

            # DBSession.add(entity_copy)
            CACHE.set(objects = [entity_copy, ], DBSession=DBSession)
            DBSession.flush()

            id_id_copy = (entity_copy.client_id, entity_copy.object_id)
            id_id_map[id_id] = id_id_copy

            return id_id_copy

        # Copying entity associations, taking care to properly process inter-entity references.

        entity_query = DBSession.query(Entity).filter(
            DictionaryPerspective.parent_client_id == dictionary_cid,
            DictionaryPerspective.parent_object_id == dictionary_oid,
            DictionaryPerspective.marked_for_deletion == False,
            LexicalEntry.parent_client_id == DictionaryPerspective.client_id,
            LexicalEntry.parent_object_id == DictionaryPerspective.object_id,
            LexicalEntry.marked_for_deletion == False,
            Entity.parent_client_id == LexicalEntry.client_id,
            Entity.parent_object_id == LexicalEntry.object_id,
            Entity.marked_for_deletion == False)

        entity_dict = {
            (entity.client_id, entity.object_id): entity
                for entity in entity_query.all()}

        for id_id in entity_dict.keys():
            copy_entity(id_id)

        log.debug('dictionary_copy {0}/{1} {2}: {3} entities'.format(
            dictionary_cid, dictionary_oid, user_id,
            len(entity_dict)))

        # Successfully copied the dictionary, returning copy counts.

        log.debug('dictionary_copy {0}/{1} {2}: {3} objects total'.format(
            dictionary_cid, dictionary_oid, user_id,
            len(id_id_map)))

        return {
            'entity_count': len(entity_dict),
            'lexical_entry_count': entry_count,
            'perspective_count': perspective_count,
            'to_field_count': len(to_field_dict),
            'total': len(id_id_map)}

    # Some unknown exception.

    except Exception as exception:

        traceback_string = ''.join(traceback.format_exception(
            exception, exception, exception.__traceback__))[:-1]

        log.debug('dictionary_copy: exception')
        log.debug(traceback_string)

        request.response.status = HTTPInternalServerError.code

        return {
            'error': 'unknown exception',
            'traceback': traceback_string}


@view_config(route_name='dictionary_info', renderer='json', request_method='GET')
def dictionary_info(request):  # TODO: test
    response = dict()
    client_id = request.matchdict.get('client_id')
    object_id = request.matchdict.get('object_id')
    starting_date = request.GET.get('starting_date')
    if starting_date:
        starting_date = datetime.datetime(starting_date)
    ending_date = request.GET.get('ending_date')
    if ending_date:
        ending_date = datetime.datetime(ending_date)
    dictionary = DBSession.query(Dictionary).filter_by(client_id=client_id, object_id=object_id).first()
    if dictionary:
        if not dictionary.marked_for_deletion:
            clients_to_users_dict = cache_clients()
            # todo: in one iteration

            types = []
            result = []
            for perspective in dictionary.dictionaryperspective:
                path = request.route_url('perspective_fields',
                                         dictionary_client_id=perspective.parent_client_id,
                                         dictionary_object_id=perspective.parent_object_id,
                                         perspective_client_id=perspective.client_id,
                                         perspective_object_id=perspective.object_id
                                         )
                subreq = Request.blank(path)
                subreq.method = 'GET'
                subreq.headers = request.headers
                resp = request.invoke_subrequest(subreq)
                fields = resp.json["fields"]
                for field in fields:
                    entity_type = field['entity_type']
                    if entity_type not in types:
                        types.append(entity_type)
                    if 'contains' in field:
                        for field2 in field['contains']:
                            entity_type = field2['entity_type']
                            if entity_type not in types:
                                types.append(entity_type)

            for perspective in dictionary.dictionaryperspective:
                for lex in perspective.lexicalentry:
                    result = user_counter(lex.track(True), result, starting_date, ending_date, types,
                                          clients_to_users_dict)

            response['count'] = result
            request.response.status = HTTPOk.code
            return response

    request.response.status = HTTPNotFound.code
    return {'error': str("No such dictionary in the system")}



@view_config(route_name='dictionary_roles', renderer='json', request_method='GET', permission='view')
def view_dictionary_roles(request):  # tested & in docs
    response = dict()
    client_id = request.matchdict.get('client_id')
    object_id = request.matchdict.get('object_id')
    dictionary = DBSession.query(Dictionary).filter_by(client_id=client_id, object_id=object_id).first()
    if dictionary:
        if not dictionary.marked_for_deletion:
            # Chunk 9.3 Step 4: enumeration source migrated to Keto.
            # Wire shape preserved: {role_name: [user_ids]} keyed by
            # BaseGroup.name (the human-readable label like "Can edit
            # dictionary options"). Per-namespace lookup, then map relation
            # back to BaseGroup → BaseGroup.name. Organizations side
            # returns empty per migration rationale (see resolve_roles in
            # gql_dictionary.py).
            # Chunk 11.5: build role map from DICTIONARY_DEFAULTS +
            # BASEGROUP_NAMES constants instead of querying BaseGroup.
            from lingvodoc import keto_client, permissions
            from lingvodoc.permissions import DICTIONARY_DEFAULTS, BASEGROUP_NAMES
            obj = f"{client_id}_{object_id}"

            defaults_by_ns = collections.defaultdict(set)
            for ns, action in DICTIONARY_DEFAULTS:
                defaults_by_ns[ns].add(action)

            roles_users = {BASEGROUP_NAMES[(ns, a)]: []
                           for ns, a in DICTIONARY_DEFAULTS}
            roles_organizations = {BASEGROUP_NAMES[(ns, a)]: []
                                   for ns, a in DICTIONARY_DEFAULTS}

            for ns, actions_in_ns in defaults_by_ns.items():
                user_relations = permissions.list_permissions_on_object_dispatch(ns, obj)
                for user_id, relations in user_relations.items():
                    for rel in relations:
                        if rel not in actions_in_ns:
                            continue
                        name = BASEGROUP_NAMES.get((ns, rel))
                        if name is None:
                            continue
                        roles_users[name].append(user_id)

            response['roles_users'] = roles_users
            response['roles_organizations'] = roles_organizations

            request.response.status = HTTPOk.code
            return response
    request.response.status = HTTPNotFound.code
    return {'error': str("No such dictionary in the system")}


@view_config(route_name='dictionary_roles', renderer='json', request_method='POST', permission='create')
def edit_dictionary_roles(request):  # tested & in docs
    DBSession.execute("LOCK TABLE user_to_group_association IN EXCLUSIVE MODE;")
    DBSession.execute("LOCK TABLE organization_to_group_association IN EXCLUSIVE MODE;")
    response = dict()
    client_id = request.matchdict.get('client_id')
    object_id = request.matchdict.get('object_id')

    url = request.route_url('dictionary_roles',
                            client_id=client_id,
                            object_id=object_id)
    subreq = Request.blank(url)
    subreq.method = 'GET'
    headers = {'Cookie': request.headers['Cookie']}
    subreq.headers = headers
    previous = request.invoke_subrequest(subreq).json_body

    if type(request.json_body) == str:
        req = json.loads(request.json_body)
    else:
        req = request.json_body

    for role_name in req['roles_users']:
        remove_list = list()
        for user in req['roles_users'][role_name]:
            if user in previous['roles_users'][role_name]:
                previous['roles_users'][role_name].remove(user)
                remove_list.append(user)
        for user in remove_list:
            req['roles_users'][role_name].remove(user)

    for role_name in req['roles_organizations']:
        remove_list = list()
        for user in req['roles_organizations'][role_name]:
            if user in previous['roles_organizations'][role_name]:
                previous['roles_organizations'][role_name].remove(user)
                req['roles_organizations'][role_name].remove(user)
        for user in remove_list:
            req['roles_users'][role_name].remove(user)

    delete_flag = False

    for role_name in previous['roles_users']:
        if previous['roles_users'][role_name]:
            delete_flag = True
            break

    for role_name in previous['roles_organizations']:
        if previous['roles_organizations'][role_name]:
            delete_flag = True
            break
    if delete_flag:
        subreq = Request.blank(url)
        subreq.json = previous
        subreq.method = 'PATCH'
        headers = {'Cookie': request.headers['Cookie']}
        subreq.headers = headers
        response = request.invoke_subrequest(subreq)
        # if response.status_code != 200:
        #     request.response = response
        #     return response.json_body
    roles_users = None
    if 'roles_users' in req:
        roles_users = req['roles_users']
    roles_organizations = None
    if 'roles_organizations' in req:
        roles_organizations = req['roles_organizations']
    dictionary = DBSession.query(Dictionary).filter_by(client_id=client_id, object_id=object_id).first()
    if dictionary:
        if not dictionary.marked_for_deletion:
            if roles_users:
                for role_name in roles_users:
                    base = DBSession.query(BaseGroup).filter_by(name=role_name,
                                                                dictionary_default=True).first()
                    if not base:
                        request.response.status = HTTPNotFound.code
                        return {'error': str("No such role in the system")}

                    group = DBSession.query(Group).filter_by(base_group_id=base.id,
                                                             subject_object_id=object_id,
                                                             subject_client_id=client_id).first()

                    client = DBSession.query(Client).filter_by(id=request.authenticated_userid).first()

                    userlogged = DBSession.query(User).filter_by(id=client.user_id).first()

                    # Chunk 11.7 amendment 2026-04-26: route through dispatch (was
                    # 3-branch hand-rolled SQL: `userlogged in group.users` (specific),
                    # `userlogged.organizations × group.organizations` (org-derived,
                    # vacuous in production per Open Q2), `userlogged in
                    # override_group.users` (wildcard); under KETO_ENABLED all 3
                    # would return stale SQL and falsely deny role-mgmt). Dispatch
                    # collapses specific + wildcard via batch_check; org-derived
                    # path dropped (would need separate refactor if/when revived).
                    from lingvodoc import acl as _acl
                    permitted = bool(userlogged.is_active and _acl.check_dispatch_for_user(
                        userlogged, base.action, base.subject, (client_id, object_id)))

                    if permitted:
                        users = roles_users[role_name]
                        for userid in users:
                            user = DBSession.query(User).filter_by(id=userid).first()
                            if user:
                                # add_user_to_group idempotent; guard dropped.
                                add_user_to_group(user, group)
                    else:
                        if roles_users[role_name]:
                            request.response.status = HTTPForbidden.code
                            return {'error': str("Not enough permission")}

            if roles_organizations:
                for role_name in roles_organizations:
                    base = DBSession.query(BaseGroup).filter_by(name=role_name,
                                                                dictionary_default=True).first()
                    if not base:
                        request.response.status = HTTPNotFound.code
                        return {'error': str("No such role in the system")}

                    group = DBSession.query(Group).filter_by(base_group_id=base.id,
                                                             subject_object_id=object_id,
                                                             subject_client_id=client_id).first()

                    client = DBSession.query(Client).filter_by(id=request.authenticated_userid).first()

                    userlogged = DBSession.query(User).filter_by(id=client.user_id).first()

                    # Chunk 11.7 amendment 2026-04-26: route through dispatch (was
                    # 3-branch hand-rolled SQL: `userlogged in group.users` (specific),
                    # `userlogged.organizations × group.organizations` (org-derived,
                    # vacuous in production per Open Q2), `userlogged in
                    # override_group.users` (wildcard); under KETO_ENABLED all 3
                    # would return stale SQL and falsely deny role-mgmt). Dispatch
                    # collapses specific + wildcard via batch_check; org-derived
                    # path dropped (would need separate refactor if/when revived).
                    from lingvodoc import acl as _acl
                    permitted = bool(userlogged.is_active and _acl.check_dispatch_for_user(
                        userlogged, base.action, base.subject, (client_id, object_id)))

                    if permitted:
                        orgs = roles_organizations[role_name]
                        for orgid in orgs:
                            org = DBSession.query(Organization).filter_by(id=orgid).first()
                            if org:
                                if org not in group.organizations:
                                    group.organizations.append(org)
                    else:
                        if roles_organizations[role_name]:
                            request.response.status = HTTPForbidden.code
                            return {'error': str("Not enough permission")}

            request.response.status = HTTPOk.code
            return response
    request.response.status = HTTPNotFound.code
    return {'error': str("No such dictionary in the system")}


@view_config(route_name='dictionary_roles', renderer='json', request_method='PATCH', permission='delete')
def delete_dictionary_roles(request):  # & in docs
    response = dict()
    client_id = request.matchdict.get('client_id')
    object_id = request.matchdict.get('object_id')

    if type(request.json_body) == str:
        req = json.loads(request.json_body)
    else:
        req = request.json_body

    roles_users = None
    if 'roles_users' in req:
        roles_users = req['roles_users']
    roles_organizations = None
    if 'roles_organizations' in req:
        roles_organizations = req['roles_organizations']
    dictionary = DBSession.query(Dictionary).filter_by(client_id=client_id, object_id=object_id).first()
    if dictionary:
        if not dictionary.marked_for_deletion:
            if roles_users:
                for role_name in roles_users:
                    base = DBSession.query(BaseGroup).filter_by(name=role_name,
                                                                dictionary_default=True).first()
                    if not base:
                        request.response.status = HTTPNotFound.code
                        return {'error': str("No such role in the system")}

                    group = DBSession.query(Group).filter_by(base_group_id=base.id,
                                                             subject_object_id=object_id,
                                                             subject_client_id=client_id).first()

                    client = DBSession.query(Client).filter_by(id=request.authenticated_userid).first()

                    userlogged = DBSession.query(User).filter_by(id=client.user_id).first()

                    # Chunk 11.7 amendment 2026-04-26: route through dispatch (was
                    # 3-branch hand-rolled SQL: `userlogged in group.users` (specific),
                    # `userlogged.organizations × group.organizations` (org-derived,
                    # vacuous in production per Open Q2), `userlogged in
                    # override_group.users` (wildcard); under KETO_ENABLED all 3
                    # would return stale SQL and falsely deny role-mgmt). Dispatch
                    # collapses specific + wildcard via batch_check; org-derived
                    # path dropped (would need separate refactor if/when revived).
                    from lingvodoc import acl as _acl
                    permitted = bool(userlogged.is_active and _acl.check_dispatch_for_user(
                        userlogged, base.action, base.subject, (client_id, object_id)))

                    if permitted:
                        users = roles_users[role_name]
                        for userid in users:
                            user = DBSession.query(User).filter_by(id=userid).first()
                            if user:
                                if user.id == userlogged.id:
                                    request.response.status = HTTPForbidden.code
                                    return {'error': str("Cannot delete roles from self")}
                                # revoke_user_permission idempotent; guard dropped.
                                revoke_user_permission(
                                    user, group.parent,
                                    subject_id=(group.subject_client_id, group.subject_object_id))
                    else:
                        if roles_users[role_name]:
                            request.response.status = HTTPForbidden.code
                            return {'error': str("Not enough permission")}

            if roles_organizations:
                for role_name in roles_organizations:
                    base = DBSession.query(BaseGroup).filter_by(name=role_name,
                                                                dictionary_default=True).first()
                    if not base:
                        request.response.status = HTTPNotFound.code
                        return {'error': str("No such role in the system")}

                    group = DBSession.query(Group).filter_by(base_group_id=base.id,
                                                             subject_object_id=object_id,
                                                             subject_client_id=client_id).first()

                    client = DBSession.query(Client).filter_by(id=request.authenticated_userid).first()

                    userlogged = DBSession.query(User).filter_by(id=client.user_id).first()

                    # Chunk 11.7 amendment 2026-04-26: route through dispatch (was
                    # 3-branch hand-rolled SQL: `userlogged in group.users` (specific),
                    # `userlogged.organizations × group.organizations` (org-derived,
                    # vacuous in production per Open Q2), `userlogged in
                    # override_group.users` (wildcard); under KETO_ENABLED all 3
                    # would return stale SQL and falsely deny role-mgmt). Dispatch
                    # collapses specific + wildcard via batch_check; org-derived
                    # path dropped (would need separate refactor if/when revived).
                    from lingvodoc import acl as _acl
                    permitted = bool(userlogged.is_active and _acl.check_dispatch_for_user(
                        userlogged, base.action, base.subject, (client_id, object_id)))

                    if permitted:
                        orgs = roles_organizations[role_name]
                        for orgid in orgs:
                            org = DBSession.query(Organization).filter_by(id=orgid).first()
                            if org:
                                if org in group.organizations:
                                    group.organizations.remove(org)
                    else:
                        if roles_organizations[role_name]:
                            request.response.status = HTTPForbidden.code
                            return {'error': str("Not enough permission")}

            request.response.status = HTTPOk.code
            return response
    request.response.status = HTTPNotFound.code
    return {'error': str("No such dictionary in the system")}


@view_config(route_name='dictionary_status', renderer='json', request_method='GET')
def view_dictionary_status(request):  # tested & in docs
    response = dict()
    client_id = request.matchdict.get('client_id')
    object_id = request.matchdict.get('object_id')
    dictionary = DBSession.query(Dictionary).filter_by(client_id=client_id, object_id=object_id).first()
    if dictionary and not dictionary.marked_for_deletion:
        response['state_translation_gist_client_id'] = dictionary.state_translation_gist_client_id
        response['state_translation_gist_object_id'] = dictionary.state_translation_gist_object_id
        atom = DBSession.query(TranslationAtom).filter_by(parent_client_id=dictionary.state_translation_gist_client_id,
                                                          parent_object_id=dictionary.state_translation_gist_object_id,
                                                          locale_id=int(request.cookies['locale_id'])).first()
        response['status'] = atom.content
        request.response.status = HTTPOk.code
        return response
    request.response.status = HTTPNotFound.code
    return {'error': str("No such dictionary in the system")}


@view_config(route_name='dictionary_status', renderer='json', request_method='PUT', permission='edit')
def edit_dictionary_status(request):  # tested & in docs
    response = dict()
    client_id = request.matchdict.get('client_id')
    object_id = request.matchdict.get('object_id')
    dictionary = DBSession.query(Dictionary).filter_by(client_id=client_id, object_id=object_id).first()
    if dictionary and not dictionary.marked_for_deletion:
        if type(request.json_body) == str:
            req = json.loads(request.json_body)
        else:
            req = request.json_body
        dictionary.state_translation_gist_client_id = req['state_translation_gist_client_id']
        dictionary.state_translation_gist_object_id = req['state_translation_gist_object_id']
        atom = DBSession.query(TranslationAtom).filter_by(parent_client_id=req['state_translation_gist_client_id'],
                                                          parent_object_id=req['state_translation_gist_object_id'],
                                                          locale_id=int(request.cookies['locale_id'])).first()
        response['status'] = atom.content
        request.response.status = HTTPOk.code
        return response
    request.response.status = HTTPNotFound.code
    return {'error': str("No such dictionary in the system")}


@view_config(route_name='dictionaries', renderer='json', request_method='POST')
def dictionaries_list(request):  # TODO: test
    req = request.json_body
    response = dict()
    user_created = req.get('user_created')
    corpora = req.get('corpora')
    author = req.get('author')
    published = req.get('published')
    user_participated = req.get('user_participated')
    organization_participated = req.get('organization_participated')
    languages = req.get('languages')

    dicts = DBSession.query(Dictionary).filter(Dictionary.marked_for_deletion==False)

    if corpora is not None:
        if corpora:
            dicts = dicts.filter(Dictionary.category == 1)
        else:
            dicts = dicts.filter(Dictionary.category == 0)

    if published:
        subreq = Request.blank('/translation_service_search')
        subreq.method = 'POST'
        subreq.headers = request.headers
        subreq.json = {'searchstring': 'Published'}
        headers = dict()
        if request.headers.get('Cookie'):
            headers = {'Cookie': request.headers['Cookie']}
        subreq.headers = headers
        resp = request.invoke_subrequest(subreq)

        if 'error' not in resp.json:
            state_translation_gist_object_id, state_translation_gist_client_id = resp.json['object_id'], resp.json['client_id']
        else:
            raise KeyError("Something wrong with the base", resp.json['error'])

        subreq = Request.blank('/translation_service_search')
        subreq.method = 'POST'
        subreq.headers = request.headers
        subreq.json = {'searchstring': 'Limited access'}  # todo: fix
        headers = dict()
        if request.headers.get('Cookie'):
            headers = {'Cookie': request.headers['Cookie']}
        subreq.headers = headers
        resp = request.invoke_subrequest(subreq)

        if 'error' not in resp.json:
            limited_object_id, limited_client_id = resp.json['object_id'], resp.json['client_id']
        else:
            raise KeyError("Something wrong with the base", resp.json['error'])

        dicts = dicts.filter(or_(and_(Dictionary.state_translation_gist_object_id == state_translation_gist_object_id,
                                      Dictionary.state_translation_gist_client_id == state_translation_gist_client_id),
                                 and_(Dictionary.state_translation_gist_object_id == limited_object_id,
                                      Dictionary.state_translation_gist_client_id == limited_client_id))).join(
            DictionaryPerspective) \
            .filter(or_(and_(DictionaryPerspective.state_translation_gist_object_id == state_translation_gist_object_id,
                             DictionaryPerspective.state_translation_gist_client_id == state_translation_gist_client_id),
                        and_(DictionaryPerspective.state_translation_gist_object_id == limited_object_id,
                             DictionaryPerspective.state_translation_gist_client_id == limited_client_id)))

    if user_created:
        clients = DBSession.query(Client).filter(Client.user_id.in_(user_created)).all()
        cli = [o.id for o in clients]
        response['clients'] = cli
        dicts = dicts.filter(Dictionary.client_id.in_(cli))

    if languages:
        langs = [(o['client_id'], o['object_id']) for o in languages]
        dicts.filter(tuple_(Dictionary.parent_client_id, Dictionary.parent_object_id).in_(langs))

    if organization_participated:
        organization = DBSession.query(Organization).filter(Organization.id.in_(organization_participated)).first()
        users = organization.users
        users_id = [o.id for o in users]

        clients = DBSession.query(Client).filter(Client.user_id.in_(users_id)).all()
        cli = [o.id for o in clients]
        # todo: will break if organization_participated and user_prticipated applied at the same time
        dicts = dicts.join(DictionaryPerspective).join(LexicalEntry).join(LexicalEntry.entity).filter(
            or_(
                Dictionary.client_id.in_(cli),
                DictionaryPerspective.client_id.in_(cli),
                LexicalEntry.client_id.in_(cli),
                Entity.client_id.in_(cli)
            )
        )

    if user_participated:
        clients = DBSession.query(Client).filter(Client.user_id.in_(user_participated)).all()
        cli = [o.id for o in clients]
        dicts = dicts.join(DictionaryPerspective).join(LexicalEntry).join(LexicalEntry.entity).filter(
            or_(
                Dictionary.client_id.in_(cli),
                DictionaryPerspective.client_id.in_(cli),
                LexicalEntry.client_id.in_(cli),
                Entity.client_id.in_(cli)
            )
        )

    dictionaries = list()
    dicts = dicts.order_by(Dictionary.client_id, Dictionary.object_id)
    for dct in dicts:
        path = request.route_url('dictionary',
                                 client_id=dct.client_id,
                                 object_id=dct.object_id)
        subreq = Request.blank(path)
        subreq.method = 'GET'
        subreq.headers = request.headers
        resp = request.invoke_subrequest(subreq)
        if 'error' not in resp.json:
            dictionaries += [resp.json]

    if author:
        user = DBSession.query(User).filter_by(id=author).first()
        dictstemp = []
        group_tuples = []
        isadmin = False
        # Chunk 11.7 amendment 2026-04-26: route through dispatch (was
        # `for group in user.groups:` SQL ORM walk on
        # user_to_group_association → Group → BaseGroup; under KETO_ENABLED
        # that returns stale data because Keto-only grants don't appear in
        # SQL. Same shape as the query.py:2238 LOOK AT ME site migrated in
        # Chunk 9.3 Phase 4a; this site was a parallel miss.
        from lingvodoc import permissions as _perms
        user_perms = _perms.list_permissions_of_user_dispatch(user.id)
        # Two-pass: (1) check for wildcard admin grants on any default
        # basegroup pair (matches `if group.subject_override and
        # group.parent.{dictionary,perspective}_default`); (2) collect
        # specific-object grants on dictionary_default basegroup pairs
        # for the dictstemp list (matches the per-group dict tuple).
        wildcard_default_pairs = set(_perms.DICTIONARY_DEFAULTS) | set(_perms.PERSPECTIVE_DEFAULTS)
        for ns, action in wildcard_default_pairs:
            if action in user_perms.get(ns, {}).get('__all__', ()):
                isadmin = True
                break
        if not isadmin:
            # Specific dictionary-default grants → dict tuples.
            for ns, action in _perms.DICTIONARY_DEFAULTS:
                for obj_str, actions in user_perms.get(ns, {}).items():
                    if obj_str == '__all__' or '_' not in obj_str:
                        continue
                    if action in actions:
                        cid_str, oid_str = obj_str.split('_', 1)
                        try:
                            dcttmp = (int(cid_str), int(oid_str))
                        except ValueError:
                            continue
                        if dcttmp not in dictstemp:
                            dictstemp.append(dcttmp)
            # All specific subject_ids the user has any grant on → fed
            # into perspective lookup downstream (matches the original
            # per-group `group_tuples.append(...)` for ALL groups).
            seen_subjects = set()
            for ns_data in user_perms.values():
                for obj_str in ns_data.keys():
                    if obj_str == '__all__' or '_' not in obj_str:
                        continue
                    cid_str, oid_str = obj_str.split('_', 1)
                    try:
                        st = (int(cid_str), int(oid_str))
                    except ValueError:
                        continue
                    if st not in seen_subjects:
                        seen_subjects.add(st)
                        group_tuples.append(st)

        list_remainder = group_tuples[:1000]
        group_tuples = group_tuples[1000:]
        dicti = list()
        while list_remainder:
            dicti+= DBSession.query(Dictionary) \
                .join(DictionaryPerspective) \
                .filter(tuple_(DictionaryPerspective.client_id, DictionaryPerspective.object_id).in_(list_remainder)) \
                .all()
            list_remainder = group_tuples[:1000]
            group_tuples = group_tuples[1000:]
        for d in dicti:
            dcttmp = (d.client_id, d.object_id)
            if dcttmp not in dictstemp:
                dictstemp += [dcttmp]
        if not isadmin:
            dictionaries = [o for o in dictionaries if (o['client_id'], o['object_id']) in dictstemp]
    response['dictionaries'] = dictionaries
    request.response.status = HTTPOk.code

    return response


@view_config(route_name='published_dictionaries', renderer='json', request_method='POST')
def published_dictionaries_list(request):  # tested.   # TODO: test with org
    req = request.json_body
    response = dict()
    group_by_org = req.get('group_by_org', None)
    group_by_lang = req.get('group_by_lang', None)
    visible = req.get('visible', None)
    dicts = DBSession.query(Dictionary).filter_by(marked_for_deletion=False)
    subreq = Request.blank('/translation_service_search')
    subreq.method = 'POST'
    subreq.headers = request.headers
    subreq.json = {'searchstring': 'Published'}
    headers = dict()
    if request.headers.get('Cookie'):
        headers = {'Cookie': request.headers['Cookie']}
    subreq.headers = headers
    resp = request.invoke_subrequest(subreq)

    if 'error' not in resp.json:
        state_translation_gist_object_id, state_translation_gist_client_id = resp.json['object_id'], resp.json['client_id']
    else:
        raise KeyError("Something wrong with the base", resp.json['error'])

    subreq = Request.blank('/translation_service_search')
    subreq.method = 'POST'
    subreq.headers = request.headers
    subreq.json = {'searchstring': 'Limited access'}  # todo: fix
    headers = dict()
    if request.headers.get('Cookie'):
        headers = {'Cookie': request.headers['Cookie']}
    subreq.headers = headers
    resp = request.invoke_subrequest(subreq)

    if 'error' not in resp.json:
        limited_object_id, limited_client_id = resp.json['object_id'], resp.json['client_id']
    else:
        raise KeyError("Something wrong with the base", resp.json['error'])

    if visible:
        user = Client.get_user_by_client_id(authenticated_userid(request))

        # Chunk 11.7 amendment 2026-04-26: route through dispatch (was a
        # SQL JOIN onto Group × Group.users to filter perspectives the user
        # has any grant on; under KETO_ENABLED that would return empty for
        # Keto-only grants).
        # The original three-OR filter: (1) perspective in target state,
        # (2) dictionary in target state, (3) user has a grant on the
        # perspective (via Group.users join). The third branch becomes:
        # tuple_(persp.client_id, persp.object_id).in_(allowed_set).
        from sqlalchemy import tuple_ as _tuple_, literal as _literal
        from lingvodoc import permissions as _perms
        allowed_persps = set()
        if user is not None:
            user_perms = _perms.list_permissions_of_user_dispatch(user.id)
            for ns_data in user_perms.values():
                for obj_str in ns_data.keys():
                    if obj_str == '__all__' or '_' not in obj_str:
                        continue
                    cid_str, oid_str = obj_str.split('_', 1)
                    try:
                        allowed_persps.add((int(cid_str), int(oid_str)))
                    except ValueError:
                        continue
        if allowed_persps:
            user_persp_filter = _tuple_(
                DictionaryPerspective.client_id,
                DictionaryPerspective.object_id,
            ).in_(allowed_persps)
        else:
            user_persp_filter = _literal(False)

        dicts = dicts \
            .join(DictionaryPerspective) \
            .filter(or_(
                    and_(DictionaryPerspective.state_translation_gist_object_id == state_translation_gist_object_id,
                         DictionaryPerspective.state_translation_gist_client_id == state_translation_gist_client_id),
                    and_(Dictionary.state_translation_gist_object_id == state_translation_gist_object_id,
                         Dictionary.state_translation_gist_client_id == state_translation_gist_client_id),
                    user_persp_filter,
                    ))
    else:
        dicts = dicts.filter(or_(and_(Dictionary.state_translation_gist_object_id == state_translation_gist_object_id,
                             Dictionary.state_translation_gist_client_id == state_translation_gist_client_id),
                        and_(Dictionary.state_translation_gist_object_id == limited_object_id,
                             Dictionary.state_translation_gist_client_id == limited_client_id))).join(
            DictionaryPerspective) \
            .filter(or_(and_(DictionaryPerspective.state_translation_gist_object_id == state_translation_gist_object_id,
                             DictionaryPerspective.state_translation_gist_client_id == state_translation_gist_client_id),
                        and_(DictionaryPerspective.state_translation_gist_object_id == limited_object_id,
                             DictionaryPerspective.state_translation_gist_client_id == limited_client_id)))

    if group_by_lang and not group_by_org:
        return group_by_languages(dicts, request)

    if not group_by_lang and group_by_org:
        tmp = group_by_organizations(dicts, request)
        organizations = []
        for org in tmp:
            dcts = org['dicts']
            dictionaries = []
            for dct in dcts:
                path = request.route_url('dictionary',
                                         client_id=dct.client_id,
                                         object_id=dct.object_id)
                subreq = Request.blank(path)
                subreq.method = 'GET'
                subreq.headers = request.headers
                resp = request.invoke_subrequest(subreq)
                if 'error' not in resp.json:
                    dictionaries += [resp.json]
            org['dicts'] = dictionaries
            organizations += [org]
        return {'organizations': organizations}
    if group_by_lang and group_by_org:
        tmp = group_by_organizations(dicts, request)
        organizations = []
        for org in tmp:
            dcts = org['dicts']
            org['langs'] = group_by_languages(dcts, request)
            del org['dicts']
            organizations += [org]
        return {'organizations': organizations}
    dictionaries = []
    dicts = dicts.order_by("client_id", "object_id")
    for dct in dicts.all():
        path = request.route_url('dictionary',
                                 client_id=dct.client_id,
                                 object_id=dct.object_id)
        subreq = Request.blank(path)
        subreq.method = 'GET'
        subreq.headers = request.headers
        resp = request.invoke_subrequest(subreq)
        if 'error' not in resp.json:
            dictionaries += [resp.json]
    response['dictionaries'] = dictionaries
    request.response.status = HTTPOk.code

    return response





@view_config(route_name='new_dictionary', renderer='templates/create_dictionary.pt', request_method='GET')
def new_dictionary_get(request):
    client_id = authenticated_userid(request)
    user = get_user_by_client_id(client_id)
    if user is None:
        response = Response()
        return HTTPFound(location=request.route_url('login'), headers=response.headers)
    variables = {'client_id': client_id, 'user': user}
    return render_to_response('templates/create_dictionary.pt', variables, request=request)
