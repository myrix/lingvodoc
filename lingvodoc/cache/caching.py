import time
# from dogpile.cache.api import NO_VALUE
# from dogpile.cache import make_region
from redis import Redis

from lingvodoc.cache.basic.cache import CommonCache
from lingvodoc.cache.mock.cache import MockCache
from lingvodoc.cache.through.cache import ThroughCache

import uuid
import dill

# We initialize MEMOIZE to identity function so that if the cache is not initialized (e.g. when an
# automatically extracted source code documentation is being compiled), it is still possible to use it.
MEMOIZE = lambda x: x
CACHE = None


def create_region(args):
    region = make_region().configure(**args)
    return region


# wrapper(req) - is a cache wrapper. The current cache key form is
# the following: "<REQ_METHOD>:<URL_PATH>?<PARAM1>&<PARAM2>..."
# We should store the additional dictionary of prefixes like
# "<REQ_METHOD>:<URL_PATH>" in the future for invalidation purposes.
# The values of this dict is a list of suffixes like "?<PARAM1>&<PARAM2>..."
# In case POST method changes something regarding a prefix we should
# clear all cached values related to it
#
# We cache values for unauthenticated users only so far
def cache_responses(region):
    def func_wrapper(func):
        def wrapper(req):
            if 'auth_tkt' not in req.environ['webob._parsed_cookies'][0]:
                key = (req.environ['REQUEST_METHOD'] + ':' +
                       req.environ['PATH_INFO'] + '?' +
                       req.environ['QUERY_STRING'])
                cached = region.get(key)
                if cached is not NO_VALUE:
                    return cached
                cached = func(req)
                region.set(key, cached)
            else:
                cached = func(req)
            return cached
        return wrapper
    return func_wrapper


def initialize_cache(args):
    global MEMOIZE
    global CACHE
    if args is None:
        MEMOIZE = lambda func: func
        CACHE = MockCache()
        return

    # Chunk 11.5.1: extract piggybacked ACL + keto_client config (set
    # in lingvodoc/__init__.py after acl.configure(**) /
    # keto_client.configure(**)) and apply each before the Redis init
    # that consumes the rest of the kwargs. Required for spawned
    # subprocesses (mock-celery via multiprocess.Process with
    # start_method="spawn") so they don't run with the
    # MODULE-IMPORT-TIME DEFAULTS for those modules — for acl: default
    # SHADOW_MODE=False / KETO_ENABLED=False (subprocess grant_dispatch
    # would route to grant_direct, SQL only); for keto_client: default
    # READ_URL/WRITE_URL pointing to localhost:4466/4467 (subprocess
    # writes would hit whatever Keto daemon is on those ports — wrong
    # daemon when the deployment uses alternates, e.g. exp's keto_exp
    # on 4476/4477). See plan.md Chunk 11.5.1 + rationale.md "Chunk
    # 11.5.1 — subprocess-spawn ACL config propagation" for the why +
    # alternatives. The dict copy + filter also protects Redis(**redis_args)
    # downstream from unknown __acl__/__keto_client__ kwargs, without
    # mutating the caller's dict (which is shared with
    # settings['cache_kwargs'] in pserve and would lose the special
    # keys for subsequent subprocess spawns if popped in place).
    SPECIAL_KEYS = ('__acl__', '__keto_client__')
    if isinstance(args, dict):
        acl_kwargs = args.get('__acl__')
        keto_client_kwargs = args.get('__keto_client__')
        redis_args = {k: v for k, v in args.items() if k not in SPECIAL_KEYS}
    else:
        acl_kwargs = None
        keto_client_kwargs = None
        redis_args = args
    if keto_client_kwargs:
        from lingvodoc import keto_client as _keto_client
        _keto_client.configure(**keto_client_kwargs)
    if acl_kwargs:
        from lingvodoc import acl as _acl
        _acl.configure(**acl_kwargs)

    # region = make_region().configure(**redis_args)
    # MEMOIZE = cache_responses(region)
    CACHE = ThroughCache(Redis(**redis_args))


class TaskStatus():
    def __init__(self, user_id, task_family, task_details, total_stages):
        self.id = str(uuid.uuid4())
        self.user_id = str(user_id)
        self.key = "task:" + self.id
        self.current_stage = 1
        self.total_stages = total_stages
        self.progress = 0
        self.task_family = task_family
        self.task_details = task_details
        self.status = "Starting the task"
        self.result_link_list = []

        self.created_at = time.time()

        self.put_to_cache()

    def put_to_cache(self):
        if CACHE:
            CACHE.set(self.key, dill.dumps(self))
            current_tasks = CACHE.get("current_tasks:" + self.user_id)
            if current_tasks:
                current_tasks = dill.loads(current_tasks)
                if self.key not in current_tasks:
                    current_tasks.add(self.key)
            else:
                current_tasks = set([self.key])
            CACHE.set("current_tasks:" + self.user_id, dill.dumps(current_tasks))

    @classmethod
    def get_from_cache(cls, task_key):
        if CACHE:
            task = CACHE.get(task_key)
            if task:
                return dill.loads(task)
            else:
                return TaskStatus(0, "Dummy task", "task not found", 1)
        else:
            return TaskStatus(0, "Dummy task", "cache failure", 1)

    @classmethod
    def get_user_tasks(cls, user_id, clear_out=False):
        task_list = []
        if CACHE:
            current_tasks = CACHE.get("current_tasks:" + str(user_id))
            current_tasks = dill.loads(current_tasks) if current_tasks else []
            for task_id in current_tasks:
                task = CACHE.get(task_id)
                if task:
                    task = dill.loads(task)
                    task_list.append(task)
        task_list.sort(
            key=lambda task: (getattr(task, 'created_at', 0), task.id),
            reverse=True)
        if clear_out:
            return [task.__dict__ for task in task_list]
        else:
            return task_list

    def set(self, current_stage, progress, status, result_link = None, result_link_list = None):
        if current_stage:
            self.current_stage = current_stage
        self.progress = progress
        self.status = status

        self.result_link_list = [result_link] if result_link else []

        if result_link_list:
            self.result_link_list.extend(result_link_list)

        self.put_to_cache()

    def delete(self):
        if CACHE:
            current_tasks = CACHE.get("current_tasks:" + self.user_id)
            if current_tasks:
                current_tasks = dill.loads(current_tasks)
                if self.key in current_tasks:
                    current_tasks.remove(self.key)
                    CACHE.set("current_tasks:" + self.user_id, dill.dumps(current_tasks))
                    CACHE.rem(self.key)
        return None
