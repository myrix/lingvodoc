import gc
import time
from time import time as now
from datetime import datetime
import pickle
import gzip
import sys
import os
import logging
import traceback
import requests
import psutil
import transaction
import tracemalloc
import objgraph
from sqlalchemy import func, tuple_, bindparam
from sqlalchemy.dialects.postgresql import insert
from itertools import zip_longest, starmap
from lingvodoc.schema.gql_holders import ResponseError
from lingvodoc.utils import ids_to_id_query
from psycopg2.errors import UniqueViolation
from sqlalchemy.exc import IntegrityError, ResourceClosedError

from lingvodoc.models import (
    DBSession,
    Client as dbClient,
    User as dbUser,
    Email as dbEmail,
    ENGLISH_LOCALE,
    TranslationAtom as dbTranslationAtom,
    TranslationGist as dbTranslationGist,
    Field as dbField,
    Entity as dbEntity,
    LexicalEntry as dbLexicalEntry,
    Dictionary as dbDictionary,
    Language as dbLanguage,
    DictionaryPerspectiveToField as dbDictionaryPerspectiveToField,
    DictionaryPerspective as dbDictionaryPerspective,
    PublishingEntity as dbPublishingEntity,
    ParserResult as dbParserResult,
    Parser as dbParser,
    BaseGroup as dbBaseGroup,
    ObjectTOC as dbObjectTOC,
    Group as dbGroup,
    UserToGroupAssociation as dbUserToGroup
)

from pdb import set_trace as A

log = logging.getLogger(__name__)
min_date = 1735689600.0  # 2025-01-01 00:00:00
none = ''
SUCCESS = True
FAILURE = None
MEM_EDGE = 80.0

# Ordered models to create entries from independent ones
db_model_data = {
    # Translations
    'TranslationGist': dbTranslationGist,
    'TranslationAtom': dbTranslationAtom,

    # Language tree
    'Language': dbLanguage,
    'Dictionary': dbDictionary,
    'DictionaryPerspective': dbDictionaryPerspective,

    # Fields
    'Field': dbField,
    'DictionaryPerspectiveToField': dbDictionaryPerspectiveToField,

    # Lexical entries
    'LexicalEntry': dbLexicalEntry,
    'Entity': dbEntity,
    'PublishingEntity': dbPublishingEntity,

    # Parser results
    'Parser': dbParser,
    'ParserResult': dbParserResult
}

# Base groups without any relation to subjects
user_base_groups = [*range(1, 5), 9, 18, 30, 31, 32]
# Subjects for groups with relations
tables_for_roles = ['Language', 'Dictionary', 'DictionaryPerspective', 'TranslationGist', 'TranslationAtom']
tables_for_summary = ['warns', 'message', 'triumph', 'sync_point', 'Entity']

db_model_roles = {
    'User': (dbUser, ['id']),
    'Email': (dbEmail, ['email']),
    'Client': (dbClient, ['id']),
    'ObjectTOC': (dbObjectTOC, ['client_id', 'object_id']),
    'BaseGroup': (dbBaseGroup, ['id']),
    'Group': (dbGroup, ['id']),
    'UserToGroup': (dbUserToGroup, ['user_id', 'group_id'])
}

# Tuple means relative: (his_dbModel, my_suffix, his_suffix)
db_tree = {
    dbParser: [],

    dbParserResult: [
        (dbParser, 'parser_', none)
    ],

    dbPublishingEntity: [],

    dbField: [
        (dbTranslationGist, 'translation_gist_', none),
        (dbTranslationGist, 'data_type_translation_gist_', none)
    ],

    dbEntity: [
        (dbPublishingEntity, none, none),
        # fields are created or updated with perspective itself
        # no need to collect them for every entity
        # but because of collisions sometimes we have to do this
        # (dbField, 'field_', none),
        (dbEntity, 'self_', none),
        (dbLexicalEntry, 'link_', none),
        (dbParserResult, none, 'entity_')
    ],

    dbLexicalEntry: [
        (dbEntity, none, 'parent_')
    ],

    dbDictionaryPerspectiveToField: [
        (dbDictionaryPerspective, 'link_', none),
        (dbDictionaryPerspectiveToField, 'self_', none),
        (dbField, 'field_', none)
    ],

    # Entry point
    dbDictionaryPerspective: [
        (dbDictionary, 'parent_', none),
        (dbTranslationGist, 'translation_gist_', none),
        (dbTranslationGist, 'state_translation_gist_', none),
        (dbDictionaryPerspectiveToField, none, 'parent_'),
        (dbLexicalEntry, none, 'parent_')
    ],

    dbDictionary: [
        (dbLanguage, 'parent_', none),
        (dbTranslationGist, 'translation_gist_', none),
        (dbTranslationGist, 'state_translation_gist_', none)
    ],

    dbLanguage: [
        (dbLanguage, 'parent_', none),
        (dbTranslationGist, 'translation_gist_', none)
    ],

    dbTranslationGist: [
        (dbTranslationAtom, none, 'parent_')
    ],

    dbTranslationAtom: []
}

def check_memory():
    process = psutil.Process(os.getpid())
    print(f"Memory RSS: {process.memory_info().rss / 1024 / 1024:.2f} MB")


def summary(result):
    return {k: result[k] for k in result if k in tables_for_summary}


def key2str(*key):
    return ','.join([str(k) for k in key])


# For debugging
def report(epoch_times, no_caption=False):
    headers = list(epoch_times.keys())
    values = list(epoch_times.values())
    next_values = list(epoch_times.values())[1:]

    def cell(value, width):
        return f"{str(value)[:width]:<{width}}"

    def is_stamp(value):
        return isinstance(value, float)

    if not no_caption:
        caption = ' || '.join(starmap(cell, headers))
        print(f"\n{caption}", flush=True)

    for (_, w), v1, v2 in zip_longest(headers, values, next_values):
        v = datetime.fromtimestamp(v1) if is_stamp(v1) else v1
        sign = (
            '\n' if v2 is None else
            ' || ' if not is_stamp(v2) else
            ' == ' if v1 == v2 else ' << ' if v1 < v2 else ' >> ')
        print(cell(v, w), end=sign, flush=True)


def CheckPermissions(info, subject_id, action='edit'):
    # For now everyone with allowed_sync == True and any permission
    # for the perspective on remote host can add this perspective locally

    client_id = info.context.client_id
    user_id = dbClient.get_user_by_client_id(client_id)

    return (
        user_id == 1 or
        action == 'create' or
        info.context.acl_check_if(action, 'perspective', subject_id))


def CheckPerspective(perspective_id):
    db_perspective = (
        DBSession
            .query(
                dbDictionaryPerspective)
            .filter_by(
                client_id=perspective_id[0],
                object_id=perspective_id[1],
                marked_for_deletion=False)
            .first())

    return (
        db_perspective is not None)


def as_dict(obj, exclude=None):
    try:
        obj_as_dict = obj._asdict()
    except AttributeError:
        obj_as_dict = {k: v for k, v in obj.__dict__.items() if not k.startswith('_')}

    for key in (exclude or []):
        del obj_as_dict[key]

    return obj_as_dict


def as_dicts(obj, exclude=None):
    # If object is cte
    if type(obj) is not list:
        obj = DBSession.query(obj).all()

    return [as_dict(x, exclude) for x in obj]


def ListRoles(user_id, subject_ids, debug_flag=False):

    # Getting tree of entries for current user_id or subject_id
    try:
        if user_id is not None:
            filter_by_args = [dbGroup.base_group_id.in_(user_base_groups),
                              dbGroup.id == dbUserToGroup.group_id,
                              dbUserToGroup.user_id == user_id]

        elif subject_ids is not None:

            if len(subject_ids) == 0:
                return None

            filter_by_args = [tuple_(
                                dbGroup.subject_client_id,
                                dbGroup.subject_object_id
                              ).in_(ids_to_id_query(subject_ids))]
        else:
            raise NotImplementedError()

        Group = (
            DBSession
                .query(dbGroup)
                .filter(*filter_by_args)
                .distinct()
                .cte())

        if user_id:
            filter_user_to_group = filter_by_args
        else:
            filter_user_to_group = [dbUserToGroup.group_id == Group.c.id]

        UserToGroup = (
            DBSession
                .query(dbUserToGroup)
                .filter(*filter_user_to_group)
                .distinct()
                .cte())

        BaseGroup = (
            DBSession
                .query(dbBaseGroup)
                .filter(dbBaseGroup.id == Group.c.base_group_id)
                .distinct()
                .all())

        ObjectTOC = (
            DBSession
                .query(dbObjectTOC)
                .filter(dbObjectTOC.client_id == Group.c.subject_client_id,
                        dbObjectTOC.object_id == Group.c.subject_object_id)
                .distinct()
                .all()) if subject_ids else []

        User = (
            DBSession
                .query(dbUser)
                .filter(dbUser.id == UserToGroup.c.user_id)
                .distinct()
                .all()) if subject_ids else []

        Email = (
            DBSession
                .query(dbEmail)
                .filter(dbEmail.user_id == UserToGroup.c.user_id)
                .distinct()
                .all()) if subject_ids else []

        Client = (
            DBSession
                .query(dbClient)
                .filter(dbClient.id == Group.c.subject_client_id)
                .distinct()
                .all()) if subject_ids else []

        return {
            'User': as_dicts(User),
            'Email': as_dicts(Email, ['id']),
            'Client': as_dicts(Client),
            'ObjectTOC': as_dicts(ObjectTOC),
            'BaseGroup': as_dicts(BaseGroup),
            'Group': as_dicts(Group),
            'UserToGroup': as_dicts(UserToGroup)
        }

    # Debugging
    except Exception as e:
        if debug_flag:
            A()
        raise


def MergeRoles(roles_data, debug_flag=False):

    if roles_data is None:
        log.warning("\nNo any update for roles")
        return

    try:
        # Add new entries to database
        for table in db_model_roles:
            model, index = db_model_roles[table]
            for row in roles_data[table]:
                stmt = (
                    insert(model)
                        .values(**row)
                        .on_conflict_do_nothing(index_elements=index))
                DBSession.execute(stmt)
            DBSession.flush()
        transaction.commit()

        log.warning("\nAdded roles!")

    # Debugging
    except Exception as e:
        DBSession.rollback()
        transaction.abort()
        if debug_flag:
            A()
        raise


# --- xal-leak instrumentation (plans/2026_05_11_xal_memory_leak/) ---
# Three RSS samples per ListChanges call appended to /tmp/xal_leak_rss.csv:
#   pre              just inside the try, before any work
#   post-recursion   just before the finally fires (after returning result)
#   post-cleanup     in finally, after expunge_all() + gc.collect()
# Strip before merging upstream.
_XAL_LEAK_RSS_CSV = '/tmp/xal_leak_rss.csv'

def _xal_leak_vmrss_kb():
    try:
        with open(f'/proc/{os.getpid()}/status') as f:
            for line in f:
                if line.startswith('VmRSS:'):
                    return int(line.split()[1])
    except Exception:
        pass
    return -1

def _xal_leak_log_rss(stage, perspective_id, sync_point, rss_kb):
    try:
        with open(_XAL_LEAK_RSS_CSV, 'a') as f:
            f.write(
                f"{datetime.utcnow().isoformat()},{stage},"
                f"{perspective_id[0]},{perspective_id[1]},"
                f"{sync_point},{rss_kb},{os.getpid()}\n"
            )
    except Exception:
        pass


# --- xal-leak query-reuse cache ---
# Per (model, suff, action) combination, build the parameterized Query
# objects once and cache. The expression tree (BindParameter,
# _CompileLabel, etc.) is built ONCE per cache entry; only the param
# VALUES change per call via Query.params(). Eliminates the per-call
# query-construction churn that the no-CTE refactor's residual leak
# came from. Strip before merging upstream.
_xal_leak_query_cache = {}

def _xal_leak_get_query(model, suff, action):
    """Return (q_changed, q_relatives) for this (model, suff, action) combo.

    q_changed: filtered by FK + sync_point (param :_xal_sync_point)
    q_relatives: filtered by FK only

    Both expect params: _xal_cid, _xal_oid (and _xal_sync_point for q_changed).
    """
    key = (model.__name__, suff, action)
    if key in _xal_leak_query_cache:
        return _xal_leak_query_cache[key]

    cid_col = getattr(model, f'{suff}client_id')
    oid_col = getattr(model, f'{suff}object_id')

    base_filters = [
        cid_col == bindparam('_xal_cid'),
        oid_col == bindparam('_xal_oid'),
    ]
    if action == 'create':
        md_col = getattr(model, 'marked_for_deletion', None)
        if md_col is not None:
            base_filters.append(md_col == False)

    q_relatives = DBSession.query(model).filter(*base_filters)
    q_changed = q_relatives.filter(
        bindparam('_xal_sync_point') < func.date_part('EPOCH', model.updated_at))

    _xal_leak_query_cache[key] = (q_changed, q_relatives)
    return q_changed, q_relatives


def _xal_leak_diagnose():
    """Dump diagnostic info about retained SQLAlchemy objects after a ListChanges call.

    Counts gc-tracked instances of classes the colleague's tracemalloc
    flagged (DDLEventsDispatch, Column, _anonymous_label, etc.),
    introspects the SQLAlchemy engine compiled-statement cache, and
    walks gc.get_referrers() on a sample retained Column +
    _anonymous_label to identify the root holder.
    """
    try:
        import gc
        from collections import Counter

        log.warning("=== xal-leak diagnose: BEGIN ===")

        # --- 1. Type counts in gc.get_objects() ---
        watch_types = {
            'Column', '_anonymous_label', '_truncated_label',
            '_CompileLabel', 'DDLEventsDispatch', 'CTE',
            'Subquery', 'TextClause', 'BindParameter',
        }
        type_counts = Counter()
        sample_objs = {}  # type_name -> sample object

        # Single pass — gc.get_objects() can be expensive for large heaps
        all_objs = gc.get_objects()
        log.warning(f"gc.get_objects() returned {len(all_objs)} tracked objects")

        for obj in all_objs:
            tn = type(obj).__name__
            if tn in watch_types:
                type_counts[tn] += 1
                if tn not in sample_objs:
                    sample_objs[tn] = obj

        log.warning(f"GC type counts (watched): {dict(type_counts.most_common())}")
        del all_objs  # release the big list

        # --- 2. SQLAlchemy engine cache introspection ---
        try:
            bind = DBSession.bind
            cc = getattr(bind, '_compiled_cache', None)
            log.warning(
                f"engine._compiled_cache: type={type(cc).__name__} "
                f"size={len(cc) if cc is not None and hasattr(cc, '__len__') else cc!r}"
            )
        except Exception as e:
            log.warning(f"engine cache introspection failed: {e}")

        # --- 3. event.registry / _key_to_collection ---
        try:
            from sqlalchemy import event as sa_event
            reg = getattr(sa_event, 'registry', None)
            if reg is not None:
                k2c = getattr(reg, '_key_to_collection', None)
                if k2c is not None:
                    log.warning(f"event.registry._key_to_collection size: {len(k2c)}")
                else:
                    log.warning("event.registry has no _key_to_collection attr")
            else:
                log.warning("sqlalchemy.event has no registry attr")
        except Exception as e:
            log.warning(f"event registry introspection failed: {e}")

        # --- 4. Referrer walks for a sample of each type ---
        for type_name, obj in sample_objs.items():
            if obj is None:
                continue
            try:
                referrers = gc.get_referrers(obj)
                ref_type_counts = Counter(type(r).__name__ for r in referrers)
                log.warning(
                    f"sample {type_name} (id={id(obj)}): "
                    f"{len(referrers)} referrers, types={dict(ref_type_counts.most_common(10))}"
                )
                # Show first few referrers for the most-leaked types
                if type_name in ('Column', '_anonymous_label', 'DDLEventsDispatch'):
                    for i, r in enumerate(referrers[:5]):
                        desc = repr(r)
                        if len(desc) > 250:
                            desc = desc[:250] + '...'
                        log.warning(f"  {type_name}[{id(obj)}].ref[{i}] {type(r).__name__}: {desc}")
                # Don't keep a strong ref to the sample after we're done
                del referrers
            except Exception as e:
                log.warning(f"referrer walk for {type_name} failed: {e}")

        log.warning("=== xal-leak diagnose: END ===")

    except Exception as e:
        log.warning(f"_xal_leak_diagnose top-level failure: {e}")


def ListChanges(info, perspective_id, remote, sync_between, action, debug_flag=False):

    # Memory tracing
    if debug_flag and False:
        tracemalloc.start(25)
        snap1 = tracemalloc.take_snapshot()
        objgraph.show_growth()

    request = info.context.request

    # The next variables are added manually but unavailable by graphql
    variables = request.json_body.get('variables', {})
    sync_point = variables.get('sync_point')
    locale_id = (
        int(request.cookies.get('locale_id') or ENGLISH_LOCALE))
    foreign_side = sync_point is not None

    settings = request.registry.settings
    local = settings['proxy']['local']

    # Get not local suffix from sync_between
    sync_for = sync_between[not sync_between.index(local)]

    local_result = {'warns': []}
    subject_ids = set()
    id_pool = set()
    client_ids = set()
    count = 0
    repeats = 0
    expunge_count = 0
    CHUNK_SIZE = 1000

    def store_data(side, data):

        pickle_path = 'no_store'

        # Don't store result locally
        # if query went from remote server
        if foreign_side:
            return pickle_path

        try:
            storage = settings['storage']
            storage_dir = os.path.join(storage['path'], f'{side}_sync')
            pickle_path = os.path.join(storage_dir, key2str(*perspective_id))
            os.makedirs(storage_dir, exist_ok=True)

            with gzip.open(pickle_path, 'wb') as f:
                pickle.dump({'stamp': now(), **data}, f)

        except Exception as e:
            raise ResponseError(f"Cannot write pickle file {pickle_path or ''}: {e}")

        return pickle_path

    def get_sync_point():

        perspective_metadata = ((
            DBSession
                .query(
                    dbDictionaryPerspective.additional_metadata)
                .filter_by(
                    client_id = perspective_id[0],
                    object_id = perspective_id[1])
                .first()
        ) or (None,))[0] or {}

        return perspective_metadata.get(f'{sync_for}_synced_at', min_date)

    def client_list():

        client_user_ids = (
            DBSession
                .query(
                    dbClient.id,
                    dbClient.user_id)
                .filter(
                    dbClient.id.in_(client_ids))
                .all())

        user_ids = set(user_id for _, user_id in client_user_ids)

        user_objs = (
            DBSession
                .query(
                    dbUser)
                .filter(
                    dbUser.id.in_(user_ids))
                .all())

        user_dict = {obj.id: as_dict(obj) for obj in user_objs}

        return client_user_ids, user_dict

    # Running cross request and storing data locally
    def cross_request():

        remote_result = {'warns': []}

        try:
            # Changing req_path and req_data to query from remote server
            if remote_server := settings['proxy'].get(f'{remote}_server'):
                client_path = remote_server + 'api' + request.path
            else:
                raise NotImplementedError

            # Get and set session
            adapter = requests.adapters.HTTPAdapter(pool_connections=1, pool_maxsize=1, max_retries=10)
            session = requests.Session()
            session.headers.update({'Connection': 'Keep-Alive'})
            session.mount('http://', adapter)

            variables = {
                **request.json_body.get('variables', {}),
                'sync_point': get_sync_point()
            }

            req_args = {
                'json': {
                    **request.json_body,
                    'variables': variables
                },
                'cookies': request.cookies
            }

            # Query
            remote_resp = session.post(client_path, **req_args)
            resp_status = remote_resp.status_code
            remote_result.update((remote_resp.json()
                                 .get('data') or {})
                                 .get('list_changes'))

            if resp_status == 200 and remote_result.get('triumph'):
                pickle_path = store_data(remote, remote_result)

                if debug_flag:
                    log.warning(f'Foreign stored: {pickle_path} <- {remote}')
            else:
                raise ResponseError(f'Failed remote request: {resp_status=} from {remote=}')

            return summary(remote_result)

        except Exception as e:
            log.warning(str(e))

            remote_result['warns'].append(str(e))
            store_data(remote, remote_result)

            return summary(remote_result)

        finally:
            session.close()

    def get_db_objects(model, coid, suff):

        try:
            # Large perspective can totally fill memory
            # Compressed dictionary or hard-drive storing
            # need to get a plain dictionary back before
            # json-serialization. So it is not a solution
            if psutil.virtual_memory().percent > MEM_EDGE:
                message = "We have no enough RAM to synchronize this perspective"
                local_result['message'] = message
                raise RuntimeError(message)

            nonlocal count
            nonlocal repeats
            nonlocal expunge_count
            expunge_count += 1
            table = model.__name__

            if table not in local_result:
                local_result[table] = {}

            # Controlling already processed elements
            pool_item = key2str(*coid, table, suff)
            if pool_item in id_pool:
                repeats += 1
                return []
            id_pool.add(pool_item)

            # xal-leak fix: was previously building a CTE on (model, dbFilter)
            # then running two queries against the CTE — one filtered by
            # sync_point (changed_objects), one unfiltered (relatives). The
            # CTE construct was created fresh per recursion node and never
            # GC-released because each .cte() registers DDL events in
            # sqlalchemy.event.registry._key_to_collection, which holds
            # strong refs.  First fix: drop the CTE (62% RSS reduction).
            # Second fix (this code): cache the parameterized Query objects
            # per (model, suff, action) combo so the SQL expression tree
            # (BindParameter, _CompileLabel, etc.) is built once and reused
            # across recursion nodes — only the param VALUES change per call.

            q_changed, q_relatives = _xal_leak_get_query(model, suff, action)

            changed_objects = (
                q_changed
                    .params(
                        _xal_cid=coid[0],
                        _xal_oid=coid[1],
                        _xal_sync_point=local_result['sync_point'])
                    .all())

            relatives = (
                q_relatives
                    .params(_xal_cid=coid[0], _xal_oid=coid[1])
                    .all())

            for obj in changed_objects:
                client_ids.add(obj.client_id)
                obj_coid = key2str(obj.client_id, obj.object_id)
                local_result[table][obj_coid] = as_dict(obj)

                if table in tables_for_roles:
                    subject_ids.add((obj.client_id, obj.object_id))

                if debug_flag:
                    report({
                        ('Sync point', 20): local_result['sync_point'],
                        ('Updated at', 20): obj.updated_at,
                        ('Composite id', 20): f"{obj_coid},{table}",
                        ('Deleted', 12): getattr(obj, 'marked_for_deletion', 'n/a'),
                        ('Content', 20): getattr(obj, 'content', 'n/a')
                    }, no_caption=bool(count))

                count += 1

            if expunge_count % CHUNK_SIZE == 0:
                DBSession.expunge_all()
                log.warning('Cleared session')

            return relatives

        except Exception as e:
            traceback_string = ''.join(traceback.format_exception(*sys.exc_info()))
            log.warning('get_db_objects: exception')
            log.warning(traceback_string)

            local_result['warns'].append(str(e))
            return FAILURE

        finally:
            #del relatives
            #DBSession.expunge_all()
            #gc.collect()
            pass

    def process_db_objects(*args):

        model, _, _ = args

        try:
            if (objects := get_db_objects(*args)) == FAILURE:
                raise RuntimeError

            relatives = db_tree[model]

            def get_id(obj, suff):
                return [
                    getattr(obj, f"{suff}client_id"),
                    getattr(obj, f"{suff}object_id")]

            for obj in objects:
                for model, our_suff, his_suff in relatives:
                    if process_db_objects(model, get_id(obj, our_suff), his_suff) == FAILURE:
                        raise RuntimeError

            return SUCCESS

        except Exception as e:
            log.warning(str(e))
            return FAILURE

    _xal_leak_rss_post = [None]  # mutable holder so finally can read it

    try:
        # xal-leak: pre sample (start of work)
        _xal_leak_log_rss('pre', perspective_id, sync_point, _xal_leak_vmrss_kb())

        # Get client_id from security data
        if not request.authenticated_userid:
            raise ResponseError('no client_id is in request')

        # Cross-server query
        if local != remote:
            result = cross_request()
            _xal_leak_rss_post[0] = _xal_leak_vmrss_kb()
            return result

        if debug_flag:
            log.warning('\nPreparing sync...')

        # For remote query get 'sync_point' from request json
        # for local query get it from database
        local_result['sync_point'] = sync_point or get_sync_point()

        ##### Running main recursion from here #####
        if process_db_objects(dbDictionaryPerspective, perspective_id, none) == FAILURE:
            raise RuntimeError

        local_result['triumph'] = True

        if local == 'isp' and foreign_side:
            local_result['clients'] = client_list()

        if foreign_side:
            # Update result with roles for subjects
            local_result['roles'] = ListRoles(None, subject_ids, debug_flag)

        # Pickling by perspective id
        pickle_path = store_data(local, local_result)

        if debug_flag:
            log.warning(f'\nSkipped repeats: {repeats}')
            log.warning(f'Local stored: {local} -> {pickle_path}')

        _xal_leak_rss_post[0] = _xal_leak_vmrss_kb()
        return local_result if foreign_side else summary(local_result)

    except Exception as e:
        traceback_string = ''.join(traceback.format_exception(*sys.exc_info()))
        log.warning('ListChanges: exception')
        log.warning(traceback_string)

        local_result['triumph'] = False
        local_result['warns'].append(str(e))
        store_data(local, local_result)

        _xal_leak_rss_post[0] = _xal_leak_vmrss_kb()
        return local_result if foreign_side else summary(local_result)

    finally:
        # xal-leak: post-recursion sample (captured just before finally fires)
        if _xal_leak_rss_post[0] is not None:
            _xal_leak_log_rss('post-recursion', perspective_id, sync_point, _xal_leak_rss_post[0])
        log.warning('Run garbage collector')
        del local_result
        DBSession.expunge_all()
        gc.collect()
        # xal-leak: post-cleanup sample (after expunge_all + gc.collect)
        _xal_leak_log_rss('post-cleanup', perspective_id, sync_point, _xal_leak_vmrss_kb())
        # xal-leak: diagnostic dump (after cleanup, before request unwind)
        _xal_leak_diagnose()
        if debug_flag and False:
            check_memory()
            snap2 = tracemalloc.take_snapshot()
            for stat in snap2.compare_to(snap1, 'lineno')[:30]:
                print(stat)
            objgraph.show_growth()
            A()


def MergeChanges(info, perspective_id, sync_between, action='edit', debug_flag=False):

    if not CheckPermissions(info, perspective_id, action):
        return {
            'triumph': False,
            'message': "You have no permissions to do sync"
        }

    request = info.context.request
    settings = request.registry.settings
    local = settings['proxy']['local']
    remote = sync_between[not sync_between.index(local)]
    storage_path = settings['storage']['path']

    def set_synced_at(synced_at):
        db_perspective = (
            DBSession
                .query(
                    dbDictionaryPerspective)
                .filter_by(
                    client_id = perspective_id[0],
                    object_id = perspective_id[1])
                .one())

        perspective_metadata = db_perspective.additional_metadata or {}
        db_perspective.additional_metadata = {
            **perspective_metadata,
            f'{remote}_synced_at': synced_at}

    local_pickle_path = os.path.join(
        storage_path,
        f'{local}_sync',
        key2str(*perspective_id)
    )
    foreign_pickle_path = os.path.join(
        storage_path,
        f'{remote}_sync',
        key2str(*perspective_id)
    )

    try:
        pickle_path = local_pickle_path
        local_changes = {}
        foreign_changes = {}

        # Reading pickle files
        try:
            with gzip.open(pickle_path, 'rb') as f:
                local_changes = pickle.load(f)

            pickle_path = foreign_pickle_path

            with gzip.open(pickle_path, 'rb') as f:
                foreign_changes = pickle.load(f)

        except Exception as e:
            raise ResponseError(f"Cannot read file '{pickle_path}': {e}")

        if not local_changes.get('triumph') or not foreign_changes.get('triumph'):
            message = (
                ((m1 := local_changes.get('message', "")) and f"LOCAL: {m1}; ") +
                ((m2 := foreign_changes.get('message', "")) and f"REMOTE: {m2}"))
            raise ResponseError(message or 'Changes data is not correct')

        current_synced_at = local_changes['sync_point']
        next_synced_at = current_synced_at
        try:
            # Adding users and clients met in perspective into remote database
            if local != 'isp':
                client_user_ids, user_dict = foreign_changes['clients']

                for client_id, user_id in client_user_ids:

                    if not DBSession.query(dbUser).filter_by(id=user_id).first():
                        user = dbUser(**user_dict[str(user_id)])
                        DBSession.add(user)

                    if not DBSession.query(dbClient).filter_by(id=client_id).first():
                        client = dbClient(id=client_id, user_id=user_id)
                        DBSession.add(client)

                DBSession.flush()

        except (UniqueViolation, IntegrityError, ResourceClosedError):
            DBSession.rollback()
            transaction.abort()

        except Exception as e:
            if debug_flag:
                A()
            raise

        # Iterate by local changes to get maximal updating point
        # this time will be new sync_point (not real time)
        for table in db_model_data:
            for local_dict in local_changes.get(table, {}).values():
                local_update = local_dict.get('updated_at')
                next_synced_at = max(next_synced_at, local_update)

        if debug_flag:
            log.warning('\nApplying sync...')

        count = 0

        for table in db_model_data:
            table_data = foreign_changes.get(table, {})
            model = db_model_data[table]

            if debug_flag:
                print(f"Memory usage: {psutil.virtual_memory().percent}%")
                time.sleep(1)

            # Sorting within groups by recursion field to make None values before any other
            if table in ['Entity', 'DictionaryPerspectiveToField']:
                table_data = dict(sorted(
                    table_data.items(), key=lambda item: bool(item[1]['self_client_id'])))
            elif table in ['Language']:
                table_data = dict(reversed(table_data.items()))

            for obj_coid, foreign_dict in table_data.items():
                local_dict = local_changes.get(table, {}).get(obj_coid, {})
                local_update = local_dict.get('updated_at', min_date)
                foreign_update = foreign_dict.get('updated_at')
                foreign_content = foreign_dict.get('content', '')
                foreign_deleted = foreign_dict.get('marked_for_deletion')

                client_id, object_id = obj_coid.split(',')

                try:
                    db_object = (
                        DBSession
                            .query(model)
                            .filter_by(
                                client_id=client_id,
                                object_id=object_id)
                            .first())

                    action = None

                    # We don't add deleted element
                    if (db_object is None and
                          not foreign_deleted):
                        # Add new object
                        db_object = model(**foreign_dict)
                        DBSession.add(db_object)

                        action = 'added'

                    elif foreign_update > local_update:
                        # Delete client_id and object_id
                        # from dict to avoid collision
                        foreign_dict.pop('client_id', None)
                        foreign_dict.pop('object_id', None)

                        for k, v in foreign_dict.items():
                            setattr(db_object, k, v)

                        action = 'updated'

                    DBSession.flush()
                    transaction.commit()

                # Some entities correspond to corrupted fields, we'll skip them
                except (UniqueViolation, IntegrityError, ResourceClosedError):
                    DBSession.rollback()
                    transaction.abort()
                    log.warning("Rolled back session")

                except Exception as e:
                    if debug_flag:
                        A()
                    raise

                next_synced_at = max(next_synced_at, foreign_update)

                if debug_flag and action:
                    report({
                        ('Sync time', 20): current_synced_at,
                        ('Foreign update', 20): foreign_update,
                        ('Local update', 20): local_update,
                        ('Action', 8): action,
                        ('Composite id', 20): f"{obj_coid},{table}",
                        ('Foreign content', 20): foreign_content
                    }, no_caption=bool(count))

                count += 1

            DBSession.expunge_all()

        if next_synced_at > current_synced_at:
            set_synced_at(next_synced_at)
            DBSession.flush()

        # Add roles for current perspective
        MergeRoles(foreign_changes['roles'], debug_flag)

        os.remove(local_pickle_path)
        os.remove(foreign_pickle_path)

        if debug_flag:
            log.warning('\nComplete!')

        return {'triumph': True, 'message': ""}

    except Exception as e:
        message = f"Something went wrong with merging of changes: {str(e)}"
        traceback_string = ''.join(traceback.format_exception(*sys.exc_info()))
        log.warning(message)
        log.warning(traceback_string)

        return {
            'triumph': False,
            'message': message
        }

    finally:
        log.warning('Run garbage collector')
        del local_changes, foreign_changes
        gc.collect()
        if debug_flag:
            check_memory()
            #A()
