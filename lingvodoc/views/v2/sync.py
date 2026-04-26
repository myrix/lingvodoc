__author__ = 'alexander'

from lingvodoc.exceptions import CommonException
from lingvodoc.models import (
    Client,
    DBSession,
    Email,
    Passhash,
    User,
    Field,
    Locale,
    TranslationAtom,
    TranslationGist,
    ObjectTOC,
    Language,
    Dictionary,
    DictionaryPerspective,
    DictionaryPerspectiveToField,
    LexicalEntry,
    Entity,
    UserBlobs,
    Grant
)
from lingvodoc.views.v2.utils import (
    get_user_by_client_id
)

from pyramid.httpexceptions import (
    HTTPBadRequest,
    HTTPConflict,
    HTTPFound,
    HTTPNotFound,
    HTTPInternalServerError,
    HTTPOk,
    HTTPUnauthorized
)
from pyramid.renderers import render_to_response
from pyramid.response import Response
from pyramid.security import (
    authenticated_userid,
    forget,
    remember
)
from pyramid.view import view_config

from sqlalchemy import (
    and_,
    or_,
    tuple_
)

import datetime
import logging
import json
import base64
import os
from lingvodoc.models import categories
import datetime
import requests
from sqlalchemy.dialects.postgresql import insert
from lingvodoc.views.v2.delete import (
real_delete_dictionary,
real_delete_translation_gist,
real_delete_language,
real_delete_entity,
real_delete_lexical_entry,
real_delete_object,
real_delete_perspective
)
import urllib
from pdb import set_trace
from lingvodoc.cache.caching import TaskStatus
from sqlalchemy.orm.attributes import flag_modified

# Chunk 12 — Bucket C: desktop-sync is out of Keto-transition scope per the
# 2026-04-25 user decision. The 6 view handlers below that referenced the
# legacy permission model classes (BaseGroup / Group / user_to_group_association)
# now raise NotImplementedError. Pre-Chunk-12 implementation is in git
# history. If desktop-sync is ever revived, refactor as a separate feature
# using Keto-tuple identity rather than Group.id.
_SYNC_NIE_MESSAGE = (
    "sync.py is out of Keto-transition scope (Chunk 12 bucket C). "
    "If desktop-sync is revived, refactor as a separate feature using "
    "Keto-tuple identity rather than Group.id.")

log = logging.getLogger(__name__)
row2dict = lambda r: {c.name: getattr(r, c.name) for c in r.__table__.columns}
dict2ids = lambda r: {'client_id': r['client_id'], 'object_id': r['object_id']}


def create_nested_content(tmp_resp):
    if 'id' in tmp_resp[0]:
        tmp_resp = {str(o['id']): o for o in tmp_resp}
    else:
        tmp_dict = dict()
        for entry in tmp_resp:
            if str(entry['client_id']) not in tmp_dict:
                tmp_dict[str(entry['client_id'])] = {str(entry['object_id']): entry}
            else:
                tmp_dict[str(entry['client_id'])][str(entry['object_id'])] = entry
        tmp_resp = tmp_dict
    return tmp_resp


def basic_tables_content(user_id=None, client_id=None):
    raise NotImplementedError(_SYNC_NIE_MESSAGE)


@view_config(route_name='version', renderer='json', request_method='GET')
def check_version(request):
    return {}


@view_config(route_name='check_version', renderer='json', request_method='GET')
def check_version(request):
    # subreq = Request.blank(path)
    # subreq.method = 'GET'
    # subreq.headers = request.headers
    # resp = request.invoke_subrequest(subreq)
    return {}


@view_config(route_name='basic_sync', renderer='json', request_method='POST')
def basic_sync(request):
    raise NotImplementedError(_SYNC_NIE_MESSAGE)


@view_config(route_name='basic_sync_server', renderer='json', request_method='GET')
def basic_sync_server(request):
    raise NotImplementedError(_SYNC_NIE_MESSAGE)


@view_config(route_name='basic_sync_desktop', renderer='json', request_method='GET')
def basic_sync_desktop(request):
    raise NotImplementedError(_SYNC_NIE_MESSAGE)


@view_config(route_name='all_toc', renderer='json', request_method='GET')
def all_toc(request):
    tmp_resp = [row2dict(entry) for entry in DBSession.query(ObjectTOC)]
    return tmp_resp


@view_config(route_name='diff_server', renderer='json', request_method='POST')
def diff_server(request):
    dict2str = lambda x: "_".join([str(x['client_id']), str(x['object_id'])])

    # todo: rework diff
    tmp_list = DBSession.query(ObjectTOC).yield_per(10000).enable_eagerloads(False)
    existing = [row2dict(entry) for entry in tmp_list]
    req = request.json_body
    upload = list()
    existing = {dict2str(o) for o in existing}
    log.error('before looking through giant list')
    upload = [entry for entry in req if dict2str(entry) not in existing]
    log.error('after looking through giant list')
    return upload


@view_config(route_name='diff_group_server', renderer='json', request_method='POST')
def diff_group_server(request):
    raise NotImplementedError(_SYNC_NIE_MESSAGE)


@view_config(route_name='delete_sync_server', renderer='json', request_method='POST')
def delete_sync_server(request):
    dict2str = lambda x: "_".join([str(x['client_id']), str(x['object_id'])])
    non_existing = [row2dict(entry) for entry in DBSession.query(ObjectTOC).filter_by(marked_for_deletion=True)]
    req = request.json_body
    for_deletion = list()
    non_existing = {dict2str(o) for o in non_existing}
    log.error('before looking through delete list')
    for_deletion = [entry for entry in req if dict2str(entry) in non_existing]
    log.error('after looking through delete list')
    return for_deletion


def make_request(path, cookies, req_type='get', json_data=None, data=None, files=None):
    session = requests.Session()
    session.headers.update({'Connection': 'Keep-Alive'})
    adapter = requests.adapters.HTTPAdapter(pool_connections=1, pool_maxsize=1, max_retries=10)
    session.mount('http://', adapter)
    if req_type == 'get':
        status = session.get(path, cookies=cookies)
    elif data or files:
        status = session.post(path, cookies=cookies, data=data, files=files)
    elif req_type == 'post':
        status = session.post(path, json=json_data, cookies=cookies)
    else:
        return None
    return status


def check_client(current_client, client_id):
    if current_client.user_id == 1:
        return True
    client = DBSession.query(Client).filter_by(id=client_id).first()
    if not client or client.user_id != current_client.user_id:
        return False
    return True


@view_config(route_name='diff_desk', renderer='json', request_method='POST')
def diff_desk(request):
    raise NotImplementedError(_SYNC_NIE_MESSAGE)


@view_config(route_name='download_all', renderer='json', request_method='POST')
def download_all(request):
    # Bucket-C NIE: download_all orchestrates basic_sync + diff_desk via
    # subrequests, both NIE'd above. The whole orchestration is moot.
    raise NotImplementedError(_SYNC_NIE_MESSAGE)
