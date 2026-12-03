#include <assert.h>
#include <intrusive.h>
#include <intrusive/list.h>
#include <js.h>
#include <limits.h>
#include <math.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <utf.h>
#include <uv.h>
#include <wchar.h>

#include <CoreFoundation/CoreFoundation.h>
#include <JavaScriptCore/JavaScriptCore.h>

#include "jsc.h"

typedef struct js_callback_s js_callback_t;
typedef struct js_microtask_s js_microtask_t;
typedef struct js_finalizer_s js_finalizer_t;
typedef struct js_finalizer_list_s js_finalizer_list_t;
typedef struct js_delegate_s js_delegate_t;
typedef struct js_threadsafe_queue_s js_threadsafe_queue_t;
typedef struct js_teardown_task_s js_teardown_task_t;
typedef struct js_teardown_queue_s js_teardown_queue_t;
typedef struct js_rejection_s js_rejection_t;

struct js_deferred_teardown_s {
  js_env_t *env;
};

struct js_teardown_task_s {
  enum {
    js_immediate_teardown,
    js_deferred_teardown,
  } type;

  union {
    struct {
      js_teardown_cb cb;
    } immediate;

    struct {
      js_deferred_teardown_t handle;
      js_deferred_teardown_cb cb;
    } deferred;
  };

  void *data;
  intrusive_list_node_t list;
};

struct js_teardown_queue_s {
  intrusive_list_t tasks;
};

struct js_platform_s {
  js_platform_options_t options;
  uv_loop_t *loop;
};

struct js_env_s {
  uv_loop_t *loop;
  uv_async_t teardown;
  int active_handles;

  js_platform_t *platform;
  js_handle_scope_t *scope;

  uint32_t refs;
  uint32_t depth;

  JSContextGroupRef group;
  JSGlobalContextRef context;
  JSValueRef exception;
  JSObjectRef bindings;
  JSValueRef continuation_snapshot;
  js_continuation_scope_t *continuation_scope;
  js_rejection_t *rejections;

  JSValueRef default_module_id;
  JSValueRef function_id_key;

  int64_t external_memory;

  int native_depth;

  bool terminated;
  bool destroying;
  bool closing;

  js_teardown_queue_t teardown_queue;

  intrusive_list_t threadsafe_functions;

  intrusive_list_t backing_stores;

  struct {
    js_uncaught_exception_cb uncaught_exception;
    void *uncaught_exception_data;

    js_unhandled_rejection_cb unhandled_rejection;
    void *unhandled_rejection_data;

    js_stack_emptied_cb stack_emptied;
    void *stack_emptied_data;
  } callbacks;

  struct {
    JSClassRef global;
    JSClassRef wrap;
    JSClassRef finalizer;
    JSClassRef type_tag;
    JSClassRef external;
    JSClassRef function;
    JSClassRef constructor;
    JSClassRef delegate;
    JSClassRef microtask;
    JSClassRef unhandled_rejection;
  } classes;
};

struct js_handle_scope_s {
  js_handle_scope_t *parent;
  JSValueRef *values;
  size_t len;
  size_t capacity;
};

struct js_continuation_scope_s {
  js_continuation_scope_t *parent;
  JSValueRef previous;
};

struct js_rejection_s {
  JSValueRef promise;
  JSValueRef snapshot;
  js_rejection_t *next;
};

struct js_escapable_handle_scope_s {
  js_handle_scope_t *parent;
};

struct js_context_s {
  JSGlobalContextRef context;
  JSGlobalContextRef previous;
};

struct js_script_s {
  JSScriptRef script;
  JSValueRef id;
  char *name;
};

struct js_ref_s {
  JSValueRef value;
  JSWeakRef weak;
  uint32_t count;
};

struct js_deferred_s {
  JSObjectRef promise;
  JSObjectRef resolve;
  JSObjectRef reject;
};

struct js_string_view_s {
  JSStringRef value;
};

struct js_finalizer_s {
  js_env_t *env;
  void *data;
  js_finalize_cb finalize_cb;
  void *finalize_hint;
};

struct js_finalizer_list_s {
  js_finalizer_t finalizer;
  js_finalizer_list_t *next;
};

struct js_delegate_s {
  js_env_t *env;
  js_delegate_callbacks_t callbacks;
  void *data;
  js_finalize_cb finalize_cb;
  void *finalize_hint;
};

struct js_callback_s {
  js_env_t *env;
  js_function_cb cb;
  void *data;
};

struct js_microtask_s {
  js_env_t *env;
  js_task_cb cb;
  void *data;
};

struct js_callback_info_s {
  js_callback_t *callback;
  int argc;
  const JSValueRef *argv;
  JSObjectRef receiver;
  JSValueRef new_target;
};

struct js_arraybuffer_backing_store_s {
  js_env_t *env;
  atomic_uint references;
  size_t len;
  uint8_t *data;
  JSValueRef owner;
  intrusive_list_node_t list;
};

static const uint8_t js_threadsafe_function_idle = 0x0;
static const uint8_t js_threadsafe_function_running = 0x1;
static const uint8_t js_threadsafe_function_pending = 0x2;

struct js_threadsafe_queue_s {
  void **queue;
  size_t len;
  size_t capacity;
  size_t head;
  size_t tail;
};

// The lifetime of a threadsafe function is shared between the loop and the
// threads holding it: it is freed only once its async handle has finished
// closing and every thread has let go of it, possibly on another thread.
struct js_threadsafe_function_s {
  JSObjectRef function;
  js_env_t *env;
  uv_async_t async;
  uv_mutex_t lock;
  uv_cond_t available;
  js_threadsafe_queue_t queue;
  size_t queue_limit;

  enum {
    js_threadsafe_function_open,
    js_threadsafe_function_closing,
    js_threadsafe_function_closed,
  } state;

  bool aborted;
  size_t thread_count;
  atomic_int dispatch_state;
  bool handle_closing;
  void *context;
  js_finalize_cb finalize_cb;
  void *finalize_hint;
  js_threadsafe_function_cb cb;
  intrusive_list_node_t list;
};

static const char *js__platform_identifier = "javascriptcore";

static const char *js__platform_version = NULL;

static uv_once_t js__platform_version_guard = UV_ONCE_INIT;

int
js_create_platform(uv_loop_t *loop, const js_platform_options_t *options, js_platform_t **result) {
  int err;

  if (options) {
    if (options->trace_garbage_collection) {
      err = uv_os_setenv("JSC_logGC", "true");
      assert(err == 0);
    }

    if (options->disable_optimizing_compiler) {
      err = uv_os_setenv("JSC_useJIT", "false");
      assert(err == 0);
    } else {
      if (options->trace_optimizations) {
        err = uv_os_setenv("JSC_logJIT", "true");
        assert(err == 0);
      }
    }

    if (options->enable_sampling_profiler) {
      err = uv_os_setenv("JSC_useSamplingProfiler", "true");
      assert(err == 0);

      err = uv_os_setenv("JSC_samplingProfilerPath", ".");
      assert(err == 0);

      err = uv_os_setenv("JSC_collectExtraSamplingProfilerData", "true");
      assert(err == 0);

      if (options->sampling_profiler_interval > 0) {
        char interval[16];
        err = snprintf(interval, 16, "%d", options->sampling_profiler_interval);
        assert(err >= 0);

        err = uv_os_setenv("JSC_sampleInterval", interval);
        assert(err == 0);
      }
    }
  }

  js_platform_t *platform = malloc(sizeof(js_platform_t));

  platform->loop = loop;
  platform->options = options ? *options : (js_platform_options_t){};

  *result = platform;

  return 0;
}

int
js_destroy_platform(js_platform_t *platform) {
  free(platform);

  return 0;
}

int
js_get_platform_identifier(js_platform_t *platform, const char **result) {
  *result = js__platform_identifier;

  return 0;
}

static void
js__on_platform_version_init() {
  CFStringRef ref;

  ref = CFStringCreateWithCString(NULL, "com.apple.JavaScriptCore", kCFStringEncodingUTF8);

  CFBundleRef bundle = CFBundleGetBundleWithIdentifier(ref);

  CFRelease(ref);

  ref = CFStringCreateWithCString(NULL, "CFBundleVersion", kCFStringEncodingUTF8);

  CFStringRef version = CFBundleGetValueForInfoDictionaryKey(bundle, ref);

  CFRelease(ref);

  const char *ptr = CFStringGetCStringPtr(version, kCFStringEncodingUTF8);

  if (ptr) js__platform_version = strdup(ptr);

  CFRelease(version);
  CFRelease(bundle);
}

int
js_get_platform_version(js_platform_t *platform, const char **result) {
  uv_once(&js__platform_version_guard, js__on_platform_version_init);

  *result = js__platform_version;

  return 0;
}

int
js_get_platform_limits(js_platform_t *platform, js_platform_limits_t *result) {
#if SIZE_MAX == UINT64_MAX
  result->arraybuffer_length = 0x100000000;
#else
  result->arraybuffer_length = 0x7fffffff;
#endif

  result->string_length = INT_MAX;

  return 0;
}

int
js_get_platform_loop(js_platform_t *platform, uv_loop_t **result) {
  *result = platform->loop;

  return 0;
}

int
js_create_external_references(js_external_references_t **result) {
  return js_unsupported;
}

int
js_add_external_reference(js_external_references_t *references, const void *address) {
  return js_unsupported;
}

int
js_get_external_references(js_external_references_t *references, const intptr_t **data, size_t *len) {
  return js_unsupported;
}

int
js_destroy_external_references(js_external_references_t *references) {
  return js_unsupported;
}

int
js_create_rebind_handlers(js_rebind_handlers_t **result) {
  return js_unsupported;
}

int
js_add_rebind_handler(js_rebind_handlers_t *handlers, js_rebind_cb cb, void *data) {
  return js_unsupported;
}

int
js_destroy_rebind_handlers(js_rebind_handlers_t *handlers) {
  return js_unsupported;
}

static inline bool
js__on_execution_time_limit(JSContextRef context, void *data);

static inline int
js__enter_native(js_env_t *env) {
  int previous = env->native_depth;

  env->native_depth = env->depth;

  return previous;
}

static inline void
js__exit_native(js_env_t *env, int previous) {
  env->native_depth = previous;

  // JavaScriptCore turns the termination of JavaScript called from native code
  // into an ordinary exception on its way back to the native code. Request the
  // termination again rather than letting JavaScript catch that exception.
  if (env->terminated) {
    env->exception = NULL;

    JSContextGroupSetExecutionTimeLimit(env->group, 0, js__on_execution_time_limit, env);
  }
}

static void
js__on_uncaught_exception(js_env_t *env, js_value_t *error) {
  int err;

  if (env->terminated) {
    env->terminated = false;

    return;
  }

  if (env->callbacks.uncaught_exception) {
    js_handle_scope_t *scope;
    err = js_open_handle_scope(env, &scope);
    assert(err == 0);

    env->callbacks.uncaught_exception(env, error, env->callbacks.uncaught_exception_data);

    err = js_close_handle_scope(env, scope);
    assert(err == 0);
  } else {
    env->exception = (JSValueRef) error;
  }
}

static inline JSValueRef
js__swap_continuation_snapshot(js_env_t *env, JSValueRef snapshot) {
  JSValueRef previous = env->continuation_snapshot;

  env->continuation_snapshot = snapshot;

  return previous;
}

static inline void
js__open_continuation_scope(js_env_t *env, JSValueRef snapshot, js_continuation_scope_t **result) {
  js_continuation_scope_t *scope = malloc(sizeof(js_continuation_scope_t));

  scope->parent = env->continuation_scope;
  scope->previous = js__swap_continuation_snapshot(env, snapshot);

  env->continuation_scope = scope;

  *result = scope;
}

static inline void
js__close_continuation_scope(js_env_t *env, js_continuation_scope_t *scope) {
  assert(scope == env->continuation_scope);

  js__swap_continuation_snapshot(env, scope->previous);

  env->continuation_scope = scope->parent;

  free(scope);
}

static inline void
js__finalize(js_env_t *env, js_finalize_cb cb, void *data, void *hint) {
  JSValueRef previous = js__swap_continuation_snapshot(env, JSValueMakeUndefined(env->context));

  cb(env, data, hint);

  js__swap_continuation_snapshot(env, previous);
}

static inline void
js__push_rejection(js_env_t *env, JSValueRef promise) {
  js_rejection_t *rejection = malloc(sizeof(js_rejection_t));

  rejection->promise = promise;
  rejection->snapshot = env->continuation_snapshot;
  rejection->next = env->rejections;

  JSValueProtect(env->context, rejection->promise);
  JSValueProtect(env->context, rejection->snapshot);

  env->rejections = rejection;
}

static inline void
js__free_rejection(js_env_t *env, js_rejection_t *rejection) {
  JSValueUnprotect(env->context, rejection->promise);
  JSValueUnprotect(env->context, rejection->snapshot);

  free(rejection);
}

static inline void
js__free_rejections(js_env_t *env, js_rejection_t *rejection) {
  while (rejection) {
    js_rejection_t *next = rejection->next;

    js__free_rejection(env, rejection);

    rejection = next;
  }
}

static inline void
js__clear_rejections(js_env_t *env) {
  js__free_rejections(env, env->rejections);

  env->rejections = NULL;
}

static inline js_rejection_t *
js__take_rejection(js_env_t *env, JSValueRef promise) {
  for (js_rejection_t **next = &env->rejections; *next; next = &(*next)->next) {
    js_rejection_t *rejection = *next;

    if (rejection->promise == promise) {
      *next = NULL;

      // The engine reports rejections in the order they happened, and records
      // are kept newest first, so any older record left behind belongs to a
      // promise that was handled before it could be reported.
      js__free_rejections(env, rejection->next);

      return rejection;
    }
  }

  return NULL;
}

static JSValueRef
js__on_unhandled_rejection(JSContextRef context, JSObjectRef function, JSObjectRef receiver, size_t argc, const JSValueRef argv[], JSValueRef *exception) {
  int err;

  js_env_t *env = (js_env_t *) JSObjectGetPrivate(function);

  js_rejection_t *rejection = js__take_rejection(env, argv[0]);

  // JavaScriptCore reports every rejection in one go and discards exceptions
  // thrown by the callback, so a pending exception is left for the embedder and
  // the remaining rejections are dropped.
  if (env->callbacks.unhandled_rejection && env->exception == NULL) {
    js_handle_scope_t *scope;
    err = js_open_handle_scope(env, &scope);
    assert(err == 0);

    JSValueRef previous = env->continuation_snapshot;

    if (rejection) js__swap_continuation_snapshot(env, rejection->snapshot);

    env->depth++;

    int native = js__enter_native(env);

    env->callbacks.unhandled_rejection(env, (js_value_t *) argv[1], (js_value_t *) argv[0], env->callbacks.unhandled_rejection_data);

    js__exit_native(env, native);

    env->depth--;

    js__swap_continuation_snapshot(env, previous);

    err = js_close_handle_scope(env, scope);
    assert(err == 0);
  }

  if (rejection) js__free_rejection(env, rejection);

  return JSValueMakeUndefined(context);
}

static void
js__on_wrap_finalize(JSObjectRef external);

static void
js__on_finalizer_finalize(JSObjectRef external);

static void
js__on_type_tag_finalize(JSObjectRef external);

static void
js__on_function_finalize(JSObjectRef external);

static void
js__on_external_finalize(JSObjectRef external);

static void
js__on_constructor_finalize(JSObjectRef external);

static JSValueRef
js__on_delegate_get_property(JSContextRef context, JSObjectRef object, JSStringRef property, JSValueRef *exception);

static bool
js__on_delegate_set_property(JSContextRef context, JSObjectRef object, JSStringRef property, JSValueRef value, JSValueRef *exception);

static bool
js__on_delegate_delete_property(JSContextRef context, JSObjectRef object, JSStringRef property, JSValueRef *exception);

static void
js__on_delegate_get_property_names(JSContextRef context, JSObjectRef object, JSPropertyNameAccumulatorRef properties);

static void
js__on_delegate_finalize(JSObjectRef object);

static JSValueRef
js__on_microtask_call(JSContextRef context, JSObjectRef function, JSObjectRef receiver, size_t argc, const JSValueRef argv[], JSValueRef *exception);

static void
js__on_microtask_finalize(JSObjectRef object);

// Termination is deferred while native code is the innermost frame, as it
// would otherwise surface as an exception in the native code's next call into
// JavaScriptCore. Declining it makes the watchdog fire again.
static inline bool
js__on_execution_time_limit(JSContextRef context, void *data) {
  js_env_t *env = data;

  if (env->native_depth == env->depth) {
    JSContextGroupSetExecutionTimeLimit(env->group, 0, js__on_execution_time_limit, env);

    return false;
  }

  env->terminated = true;

  return true;
}

static inline void
js__reset_execution_time_limit(js_env_t *env) {
  // Keep the watchdog running with an infinite timeout to ensure that we can
  // change it in the middle of script evaluation.
  JSContextGroupSetExecutionTimeLimit(env->group, INFINITY, NULL, NULL);
}

static inline int
js__error(js_env_t *env) {
  return env->exception ? js_pending_exception : js_uncaught_exception;
}

static inline int
js__propagate_exception(js_env_t *env) {
  if (env->depth == 0) {
    JSValueRef error = env->exception;

    env->exception = NULL;

    js__reset_execution_time_limit(env);

    js__on_uncaught_exception(env, (js_value_t *) error);
  }

  return js__error(env);
}

static inline void
js__on_stack_emptied(js_env_t *env) {
  if (env->callbacks.stack_emptied == NULL) return;

  env->callbacks.stack_emptied(env, env->callbacks.stack_emptied_data);
}

// JavaScriptCore drains the microtask queue only after it has stored the
// exception thrown by the outermost call, so that exception is kept apart from
// any that the microtasks leave pending.
static inline int
js__propagate_call_exception(js_env_t *env, JSValueRef exception) {
  // Handling the exception of a terminated call resets the termination.
  bool terminated = env->terminated;

  env->exception = exception;

  int err = js__propagate_exception(env);

  if (env->depth == 0 && !terminated) js__on_stack_emptied(env);

  return err;
}

static inline void
js__clear_termination_exception(js_env_t *env) {
  if (env->depth == 0 && env->terminated) {
    JSValueRef error = env->exception;

    env->exception = NULL;

    js__reset_execution_time_limit(env);

    JSStringRef noop = JSStringCreateWithUTF8CString("");

    JSEvaluateScript(env->context, noop, NULL, NULL, 1, NULL);

    JSStringRelease(noop);
  }

  if (env->depth == 0 && !env->terminated) js__on_stack_emptied(env);
}

// Report an exception from a function that can be called with an exception
// already pending, in which case the pending exception takes precedence.
static inline int
js__propagate_exception_unless_pending(js_env_t *env, JSValueRef exception) {
  if (env->exception == NULL) env->exception = exception;

  return js__propagate_exception(env);
}

static JSValueRef
js__make_error(js_env_t *env, const char *message) {
  JSStringRef ref = JSStringCreateWithUTF8CString(message);

  JSValueRef argv[] = {JSValueMakeString(env->context, ref)};

  JSStringRelease(ref);

  return JSObjectMakeError(env->context, 1, argv, NULL);
}

// Look up a constructor on the global object as JavaScript sees it, which means
// that it may have been replaced.
static JSObjectRef
js__get_global_constructor(js_env_t *env, const char *name, JSValueRef *exception) {
  JSStringRef ref = JSStringCreateWithUTF8CString(name);

  JSValueRef value = JSObjectGetProperty(env->context, JSContextGetGlobalObject(env->context), ref, exception);

  JSStringRelease(ref);

  if (*exception) return NULL;

  if (JSValueIsObject(env->context, value) && JSObjectIsConstructor(env->context, (JSObjectRef) value)) {
    return (JSObjectRef) value;
  }

  char message[64];
  snprintf(message, sizeof(message), "%s is not a constructor", name);

  *exception = js__make_error(env, message);

  return NULL;
}

static JSObjectRef
js__get_function(js_env_t *env, JSValueRef object, const char *name, JSValueRef *exception) {
  JSValueRef value = NULL;

  if (JSValueIsObject(env->context, object)) {
    JSStringRef ref = JSStringCreateWithUTF8CString(name);

    value = JSObjectGetProperty(env->context, (JSObjectRef) object, ref, exception);

    JSStringRelease(ref);

    if (*exception) return NULL;
  }

  if (value && JSValueIsObject(env->context, value) && JSObjectIsFunction(env->context, (JSObjectRef) value)) {
    return (JSObjectRef) value;
  }

  char message[64];
  snprintf(message, sizeof(message), "%s is not a function", name);

  *exception = js__make_error(env, message);

  return NULL;
}

static double
js__get_number(js_env_t *env, JSObjectRef object, const char *name, JSValueRef *exception) {
  JSStringRef ref = JSStringCreateWithUTF8CString(name);

  JSValueRef value = JSObjectGetProperty(env->context, object, ref, exception);

  JSStringRelease(ref);

  if (*exception) return NAN;

  return JSValueToNumber(env->context, value, exception);
}

static JSObjectRef
js__construct_global(js_env_t *env, const char *name, size_t argc, const JSValueRef argv[], JSValueRef *exception) {
  JSObjectRef object = NULL;

  env->depth++;

  JSObjectRef constructor = js__get_global_constructor(env, name, exception);

  if (constructor) object = JSObjectCallAsConstructor(env->context, constructor, argc, argv, exception);

  env->depth--;

  return object;
}

static int
js__is_instance_of_global(js_env_t *env, js_value_t *value, const char *name, bool *result) {
  JSValueRef exception = NULL;

  env->depth++;

  JSObjectRef constructor = js__get_global_constructor(env, name, &exception);

  if (constructor) *result = JSValueIsInstanceOfConstructor(env->context, (JSValueRef) value, constructor, &exception);

  env->depth--;

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  return 0;
}

// The environment is kept on the global object so that callbacks can find it
// without calling into JavaScriptCore in a way that could raise a pending
// termination.
static inline void
js__attach_env(js_env_t *env, JSGlobalContextRef context) {
  JSObjectRef global = JSContextGetGlobalObject(context);

  JSObjectSetPrivate(global, env);

  // A global object created from a class without a prototype has a null
  // prototype, so restore the default of Object.prototype.
  JSObjectSetPrototype(context, global, JSObjectGetPrototype(context, JSObjectMake(context, NULL, NULL)));
}

static inline js_env_t *
js__get_env(JSContextRef context) {
  return (js_env_t *) JSObjectGetPrivate(JSContextGetGlobalObject(context));
}

// JavaScriptCore frees the memory of a buffer along with the environment it
// was created in, so a backing store that outlives it is left empty.
static void
js__detach_backing_stores(js_env_t *env) {
  intrusive_list_for_each(next, &env->backing_stores) {
    js_arraybuffer_backing_store_t *backing_store = intrusive_entry(next, js_arraybuffer_backing_store_t, list);

    intrusive_list_remove(&env->backing_stores, &backing_store->list);

    JSValueUnprotect(env->context, backing_store->owner);

    backing_store->env = NULL;
    backing_store->owner = NULL;
    backing_store->data = NULL;
    backing_store->len = 0;
  }
}

static void
js__dispose_env(js_env_t *env) {
  js__detach_backing_stores(env);

  js__clear_rejections(env);

  while (env->continuation_scope) {
    js__close_continuation_scope(env, env->continuation_scope);
  }

  if (env->default_module_id) JSValueUnprotect(env->context, env->default_module_id);

  JSValueUnprotect(env->context, env->function_id_key);

  JSClassRelease(env->classes.global);
  JSClassRelease(env->classes.wrap);
  JSClassRelease(env->classes.finalizer);
  JSClassRelease(env->classes.type_tag);
  JSClassRelease(env->classes.function);
  JSClassRelease(env->classes.external);
  JSClassRelease(env->classes.constructor);
  JSClassRelease(env->classes.delegate);
  JSClassRelease(env->classes.microtask);
  JSClassRelease(env->classes.unhandled_rejection);

  JSGlobalContextRelease(env->context);
  JSContextGroupRelease(env->group);

  free(env);
}

static inline void
js__release_handle(js_env_t *env) {
  if (--env->active_handles == 0) js__dispose_env(env);
}

static void
js__on_handle_close(uv_handle_t *handle) {
  js__release_handle((js_env_t *) handle->data);
}

static void
js__close_threadsafe_functions(js_env_t *env);

static void
js__close_env(js_env_t *env) {
  env->closing = true;

  js__close_threadsafe_functions(env);

  uv_close((uv_handle_t *) &env->teardown, js__on_handle_close);
}

static void
js__on_teardown(uv_async_t *handle) {
  js_env_t *env = (js_env_t *) handle->data;

  if (env->refs == 0) js__close_env(env);
}

int
js_create_env(uv_loop_t *loop, js_platform_t *platform, const js_env_options_t *options, js_env_t **result) {
  int err;

  JSContextGroupRef group = JSContextGroupCreate();

  JSClassRef global = JSClassCreate(&(JSClassDefinition){
    .version = 0,
    .attributes = kJSClassAttributeNoAutomaticPrototype,
    .className = "Object",
  });

  JSGlobalContextRef context = JSGlobalContextCreateInGroup(group, global);

  js_env_t *env = malloc(sizeof(js_env_t));

  js__attach_env(env, context);

  env->loop = loop;
  env->active_handles = 1;

  env->platform = platform;

  env->refs = 0;
  env->depth = 0;

  env->group = group;
  env->context = context;
  env->exception = NULL;
  env->bindings = JSObjectMake(context, NULL, NULL);
  env->continuation_snapshot = JSValueMakeUndefined(context);
  env->continuation_scope = NULL;
  env->rejections = NULL;

  env->default_module_id = NULL;

  JSStringRef function_id_key = JSStringCreateWithUTF8CString("__function_id");

  env->function_id_key = JSValueMakeSymbol(context, function_id_key);

  JSStringRelease(function_id_key);

  JSValueProtect(context, env->function_id_key);

  env->external_memory = 0;

  env->native_depth = -1;

  env->terminated = false;
  env->destroying = false;
  env->closing = false;

  intrusive_list_init(&env->teardown_queue.tasks);

  intrusive_list_init(&env->threadsafe_functions);

  intrusive_list_init(&env->backing_stores);

  env->callbacks.uncaught_exception = NULL;
  env->callbacks.uncaught_exception_data = NULL;

  env->callbacks.unhandled_rejection = NULL;
  env->callbacks.unhandled_rejection_data = NULL;

  env->callbacks.stack_emptied = NULL;
  env->callbacks.stack_emptied_data = NULL;

  env->classes.global = global;

  env->classes.wrap = JSClassCreate(&(JSClassDefinition){
    .finalize = js__on_wrap_finalize,
  });

  env->classes.finalizer = JSClassCreate(&(JSClassDefinition){
    .finalize = js__on_finalizer_finalize,
  });

  env->classes.type_tag = JSClassCreate(&(JSClassDefinition){
    .finalize = js__on_type_tag_finalize,
  });

  env->classes.function = JSClassCreate(&(JSClassDefinition){
    .finalize = js__on_function_finalize,
  });

  env->classes.external = JSClassCreate(&(JSClassDefinition){
    .finalize = js__on_external_finalize,
  });

  env->classes.constructor = JSClassCreate(&(JSClassDefinition){
    .finalize = js__on_constructor_finalize,
  });

  env->classes.delegate = JSClassCreate(&(JSClassDefinition){
    .getProperty = js__on_delegate_get_property,
    .setProperty = js__on_delegate_set_property,
    .deleteProperty = js__on_delegate_delete_property,
    .getPropertyNames = js__on_delegate_get_property_names,
    .finalize = js__on_delegate_finalize,
  });

  env->classes.microtask = JSClassCreate(&(JSClassDefinition){
    .callAsFunction = js__on_microtask_call,
    .finalize = js__on_microtask_finalize,
  });

  env->classes.unhandled_rejection = JSClassCreate(&(JSClassDefinition){
    .callAsFunction = js__on_unhandled_rejection,
  });

  js__reset_execution_time_limit(env);

  JSObjectRef on_unhandled_rejection = JSObjectMake(context, env->classes.unhandled_rejection, (void *) env);

  JSGlobalContextSetUnhandledRejectionCallback(context, on_unhandled_rejection, &env->exception);

  assert(env->exception == NULL);

  err = uv_async_init(loop, &env->teardown, js__on_teardown);
  assert(err == 0);

  env->teardown.data = (void *) env;

  uv_unref((uv_handle_t *) &env->teardown);

  *result = env;

  return 0;
}

int
js_destroy_env(js_env_t *env) {
  env->destroying = true;

  intrusive_list_for_each(next, &env->teardown_queue.tasks) {
    js_teardown_task_t *task = intrusive_entry(next, js_teardown_task_t, list);

    if (task->type == js_deferred_teardown) {
      task->deferred.cb(&task->deferred.handle, task->data);
    } else {
      task->immediate.cb(task->data);

      intrusive_list_remove(&env->teardown_queue.tasks, &task->list);

      free(task);
    }
  }

  if (env->refs == 0) {
    js__close_env(env);
  } else {
    uv_ref((uv_handle_t *) &env->teardown);
  }

  return 0;
}

int
js_create_snapshot(uv_loop_t *loop, js_platform_t *platform, const js_snapshot_options_t *options, js_env_t **result) {
  return js_unsupported;
}

int
js_take_snapshot(js_env_t *env, const void **data, size_t *len, js_snapshot_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_release_snapshot(js_snapshot_t *snapshot) {
  return -1;
}

int
js_on_uncaught_exception(js_env_t *env, js_uncaught_exception_cb cb, void *data) {
  env->callbacks.uncaught_exception = cb;
  env->callbacks.uncaught_exception_data = data;

  return 0;
}

int
js_on_unhandled_rejection(js_env_t *env, js_unhandled_rejection_cb cb, void *data) {
  env->callbacks.unhandled_rejection = cb;
  env->callbacks.unhandled_rejection_data = data;

  return 0;
}

int
js_on_stack_emptied(js_env_t *env, js_stack_emptied_cb cb, void *data) {
  env->callbacks.stack_emptied = cb;
  env->callbacks.stack_emptied_data = data;

  return 0;
}

int
js_on_dynamic_import(js_env_t *env, js_dynamic_import_cb cb, void *data) {
  return 0;
}

int
js_get_env_loop(js_env_t *env, uv_loop_t **result) {
  *result = env->loop;

  return 0;
}

int
js_get_env_platform(js_env_t *env, js_platform_t **result) {
  *result = env->platform;

  return 0;
}

int
js_open_handle_scope(js_env_t *env, js_handle_scope_t **result) {
  // Allow continuing even with a pending exception

  js_handle_scope_t *scope = malloc(sizeof(js_handle_scope_t));

  scope->parent = env->scope;
  scope->values = NULL;
  scope->len = 0;
  scope->capacity = 0;

  env->scope = scope;

  *result = scope;

  return 0;
}

int
js_close_handle_scope(js_env_t *env, js_handle_scope_t *scope) {
  // Allow continuing even with a pending exception

  for (size_t i = 0; i < scope->len; i++) {
    JSValueUnprotect(env->context, scope->values[i]);
  }

  env->scope = scope->parent;

  if (scope->values) free(scope->values);

  free(scope);

  return 0;
}

int
js_open_escapable_handle_scope(js_env_t *env, js_escapable_handle_scope_t **result) {
  return js_open_handle_scope(env, (js_handle_scope_t **) result);
}

int
js_close_escapable_handle_scope(js_env_t *env, js_escapable_handle_scope_t *scope) {
  return js_close_handle_scope(env, (js_handle_scope_t *) scope);
}

static inline void
js__attach_to_handle_scope(js_env_t *env, js_handle_scope_t *scope, JSValueRef value) {
  assert(scope);

  if (scope->len >= scope->capacity) {
    if (scope->capacity) scope->capacity *= 2;
    else scope->capacity = 4;

    scope->values = realloc(scope->values, scope->capacity * sizeof(JSValueRef));
  }

  JSValueProtect(env->context, value);

  scope->values[scope->len++] = value;
}

int
js_escape_handle(js_env_t *env, js_escapable_handle_scope_t *scope, js_value_t *escapee, js_value_t **result) {
  // Allow continuing even with a pending exception

  *result = escapee;

  js__attach_to_handle_scope(env, scope->parent, (JSValueRef) escapee);

  return 0;
}

int
js_create_context(js_env_t *env, js_context_t **result) {
  // Allow continuing even with a pending exception

  js_context_t *context = malloc(sizeof(js_context_t));

  context->context = JSGlobalContextCreateInGroup(env->group, env->classes.global);

  js__attach_env(env, context->context);

  context->previous = NULL;

  *result = context;

  return 0;
}

int
js_destroy_context(js_env_t *env, js_context_t *context) {
  // Allow continuing even with a pending exception

  JSGlobalContextRelease(context->context);

  free(context);

  return 0;
}

int
js_enter_context(js_env_t *env, js_context_t *context) {
  // Allow continuing even with a pending exception

  context->previous = env->context;

  env->context = context->context;

  return 0;
}

int
js_exit_context(js_env_t *env, js_context_t *context) {
  // Allow continuing even with a pending exception

  env->context = context->previous;

  context->previous = NULL;

  return 0;
}

int
js_get_bindings(js_env_t *env, js_value_t **result) {
  *result = (js_value_t *) env->bindings;

  js__attach_to_handle_scope(env, env->scope, env->bindings);

  return 0;
}

int
js_run_script(js_env_t *env, const char *file, size_t len, int offset, js_value_t *source, js_value_t **result) {
  if (env->exception) return js__error(env);

  JSValueRef exception = NULL;

  JSStringRef ref = JSValueToStringCopy(env->context, (JSValueRef) source, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  if (file == NULL) file = "";

  JSStringRef url = JSStringCreateWithUTF8CString(file);

  env->depth++;

  JSValueRef value = JSEvaluateScript(env->context, ref, NULL, url, offset + 1, &exception);

  env->depth--;

  JSStringRelease(ref);
  JSStringRelease(url);

  if (exception) return js__propagate_call_exception(env, exception);
  else js__clear_termination_exception(env);

  if (result) {
    *result = (js_value_t *) value;

    js__attach_to_handle_scope(env, env->scope, value);
  }

  return 0;
}

int
js_prepare_script(js_env_t *env, const char *file, size_t len, int offset, js_value_t *source, js_script_t **result) {
  if (env->exception) return js__error(env);

  if (file == NULL) file = "";

  JSStringRef url = JSStringCreateWithUTF8CString(file);

  JSStringRef source_ref = JSValueToStringCopy(env->context, (JSValueRef) source, NULL);

  JSStringRef error_message = NULL;
  int error_line = 0;

  // Compile to a reusable script reference that can be evaluated later with
  // `js_run_prepared_script()`.

  JSScriptRef compiled = JSScriptCreateFromString(env->group, url, offset + 1, source_ref, &error_message, &error_line);

  JSStringRelease(source_ref);

  if (compiled == NULL) {
    if (error_message) {
      size_t size = JSStringGetMaximumUTF8CStringSize(error_message);

      char *message = malloc(size);

      JSStringGetUTF8CString(error_message, message, size);

      js_throw_error(env, NULL, message);

      free(message);

      JSStringRelease(error_message);
    } else {
      js_throw_error(env, NULL, "Could not compile script");
    }

    JSStringRelease(url);

    return js__error(env);
  }

  // Mint a unique identifier for the script so it can be recovered as the
  // referrer of any dynamic import().

  JSValueRef id = JSValueMakeSymbol(env->context, url);

  JSValueProtect(env->context, id);

  JSStringRelease(url);

  js_script_t *script = malloc(sizeof(js_script_t));

  script->script = compiled;
  script->id = id;
  script->name = strdup(file);

  *result = script;

  return 0;
}

int
js_prepare_script_with_code_cache(js_env_t *env, const char *file, size_t len, int offset, js_value_t *source, const void *cached_data, size_t cached_data_len, bool *cache_rejected, js_script_t **result) {
  if (cache_rejected) *cache_rejected = cached_data != NULL;

  return js_prepare_script(env, file, len, offset, source, result);
}

int
js_create_script_code_cache(js_env_t *env, js_script_t *script, const void **data, size_t *len, js_code_cache_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_release_code_cache(js_code_cache_t *cache) {
  return -1;
}

int
js_run_prepared_script(js_env_t *env, js_script_t *script, js_value_t **result) {
  if (env->exception) return js__error(env);

  JSValueRef exception = NULL;

  env->depth++;

  JSValueRef value = JSScriptEvaluate(env->context, script->script, NULL, &exception);

  env->depth--;

  if (exception) return js__propagate_call_exception(env, exception);
  else js__clear_termination_exception(env);

  if (result) {
    *result = (js_value_t *) value;

    js__attach_to_handle_scope(env, env->scope, value);
  }

  return 0;
}

int
js_delete_script(js_env_t *env, js_script_t *script) {
  // Allow continuing even with a pending exception

  JSValueUnprotect(env->context, script->id);

  JSScriptRelease(script->script);

  free(script->name);
  free(script);

  return 0;
}

int
js_get_script_name(js_env_t *env, js_script_t *script, const char **result) {
  // Allow continuing even with a pending exception

  *result = script->name;

  return 0;
}

int
js_get_script_id(js_env_t *env, js_script_t *script, js_value_t **result) {
  // Allow continuing even with a pending exception

  *result = (js_value_t *) script->id;

  js__attach_to_handle_scope(env, env->scope, script->id);

  return 0;
}

int
js_get_script_by_id(js_env_t *env, js_value_t *id, js_script_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

// https://bugs.webkit.org/show_bug.cgi?id=261600
int
js_on_script_dynamic_import(js_env_t *env, js_script_t *script, js_dynamic_import_cb cb, void *data) {
  return 0;
}

// https://bugs.webkit.org/show_bug.cgi?id=261600
int
js_create_module(js_env_t *env, const char *name, size_t len, int offset, js_value_t *source, js_module_meta_cb cb, void *data, js_module_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_create_module_with_code_cache(js_env_t *env, const char *name, size_t len, int offset, js_value_t *source, const void *cached_data, size_t cached_data_len, bool *cache_rejected, js_module_meta_cb cb, void *data, js_module_t **result) {
  if (cache_rejected) *cache_rejected = cached_data != NULL;

  return js_create_module(env, name, len, offset, source, cb, data, result);
}

int
js_create_module_code_cache(js_env_t *env, js_module_t *module, const void **data, size_t *len, js_code_cache_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

// https://bugs.webkit.org/show_bug.cgi?id=261600
int
js_create_synthetic_module(js_env_t *env, const char *name, size_t len, js_value_t *const export_names[], size_t names_len, js_module_evaluate_cb cb, void *data, js_module_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

// https://bugs.webkit.org/show_bug.cgi?id=261600
int
js_delete_module(js_env_t *env, js_module_t *module) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

// https://bugs.webkit.org/show_bug.cgi?id=261600
int
js_get_module_name(js_env_t *env, js_module_t *module, const char **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

// Returns the identifier shared by all compilation units that do not carry one
// of their own, such as scripts run with `js_run_script()`. The identifier is
// created lazily and remains stable for the lifetime of the environment.
static inline JSValueRef
js__default_module_id(js_env_t *env) {
  if (env->default_module_id == NULL) {
    JSStringRef description = JSStringCreateWithUTF8CString("module");

    env->default_module_id = JSValueMakeSymbol(env->context, description);

    JSStringRelease(description);

    JSValueProtect(env->context, env->default_module_id);
  }

  return env->default_module_id;
}

// https://bugs.webkit.org/show_bug.cgi?id=261600
int
js_get_module_id(js_env_t *env, js_module_t *module, js_value_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_get_module_by_id(js_env_t *env, js_value_t *id, js_module_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_get_default_module_id(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef id = js__default_module_id(env);

  *result = (js_value_t *) id;

  js__attach_to_handle_scope(env, env->scope, id);

  return 0;
}

// https://bugs.webkit.org/show_bug.cgi?id=261600
int
js_on_module_dynamic_import(js_env_t *env, js_module_t *module, js_dynamic_import_cb cb, void *data) {
  return 0;
}

// https://bugs.webkit.org/show_bug.cgi?id=261600
int
js_get_module_namespace(js_env_t *env, js_module_t *module, js_value_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

// https://bugs.webkit.org/show_bug.cgi?id=261600
int
js_set_module_export(js_env_t *env, js_module_t *module, js_value_t *name, js_value_t *value) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

// https://bugs.webkit.org/show_bug.cgi?id=261600
int
js_instantiate_module(js_env_t *env, js_module_t *module, js_module_resolve_cb cb, void *data) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

// https://bugs.webkit.org/show_bug.cgi?id=261600
int
js_run_module(js_env_t *env, js_module_t *module, js_value_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

static inline void
js__set_weak_reference(js_env_t *env, js_ref_t *reference) {
  if (reference->value == NULL || !JSValueIsObject(env->context, reference->value)) return;

  reference->weak = JSWeakCreate(env->group, (JSObjectRef) reference->value);

  JSValueUnprotect(env->context, reference->value);

  reference->value = NULL;
}

static inline void
js__clear_weak_reference(js_env_t *env, js_ref_t *reference) {
  if (reference->weak == NULL) return;

  reference->value = JSWeakGetObject(reference->weak);

  if (reference->value) JSValueProtect(env->context, reference->value);

  JSWeakRelease(env->group, reference->weak);

  reference->weak = NULL;
}

int
js_create_reference(js_env_t *env, js_value_t *value, uint32_t count, js_ref_t **result) {
  // Allow continuing even with a pending exception

  js_ref_t *reference = malloc(sizeof(js_ref_t));

  reference->value = (JSValueRef) value;
  reference->weak = NULL;
  reference->count = count;

  JSValueProtect(env->context, reference->value);

  if (reference->count == 0) js__set_weak_reference(env, reference);

  *result = reference;

  return 0;
}

int
js_delete_reference(js_env_t *env, js_ref_t *reference) {
  // Allow continuing even with a pending exception

  if (reference->weak) JSWeakRelease(env->group, reference->weak);

  if (reference->value) JSValueUnprotect(env->context, reference->value);

  free(reference);

  return 0;
}

int
js_reference_ref(js_env_t *env, js_ref_t *reference, uint32_t *result) {
  // Allow continuing even with a pending exception

  reference->count++;

  if (reference->count == 1) js__clear_weak_reference(env, reference);

  if (result) *result = reference->count;

  return 0;
}

int
js_reference_unref(js_env_t *env, js_ref_t *reference, uint32_t *result) {
  // Allow continuing even with a pending exception

  if (reference->count > 0) {
    reference->count--;

    if (reference->count == 0) js__set_weak_reference(env, reference);
  }

  if (result) *result = reference->count;

  return 0;
}

int
js_get_reference_value(js_env_t *env, js_ref_t *reference, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef value = reference->weak ? JSWeakGetObject(reference->weak) : reference->value;

  if (value == NULL) *result = NULL;
  else {
    *result = (js_value_t *) value;

    js__attach_to_handle_scope(env, env->scope, value);
  }

  return 0;
}

static void
js__on_constructor_finalize(JSObjectRef external) {
  js_callback_t *callback = (js_callback_t *) JSObjectGetPrivate(external);

  free(callback);
}

static JSObjectRef
js__on_constructor_call(JSContextRef context, JSObjectRef new_target, size_t argc, const JSValueRef argv[], JSValueRef *exception) {
  int err;

  js_env_t *env = js__get_env(context);

  int native = js__enter_native(env);

  JSStringRef ref = JSStringCreateWithUTF8CString("__native_constructor");

  JSValueRef external = JSObjectGetProperty(context, new_target, ref, exception);

  JSStringRelease(ref);

  if (external == NULL) {
    js__exit_native(env, native);

    return NULL;
  }

  js_callback_t *callback = (js_callback_t *) JSObjectGetPrivate((JSObjectRef) external);

  JSObjectRef receiver = JSObjectMake(context, NULL, NULL);

  JSObjectSetPrototype(context, receiver, JSObjectGetPrototype(context, new_target));

  js_callback_info_t callback_info = {
    .callback = callback,
    .argc = argc,
    .argv = argv,
    .receiver = receiver,
    .new_target = new_target,
  };

  js_handle_scope_t *scope;
  err = js_open_handle_scope(env, &scope);
  assert(err == 0);

  js_value_t *result = callback->cb(env, &callback_info);

  err = js_close_handle_scope(env, scope);
  assert(err == 0);

  js__exit_native(env, native);

  JSValueRef value;

  if (result == NULL) value = JSValueMakeUndefined(env->context);
  else value = (JSValueRef) result;

  if (env->exception == NULL) return receiver;

  *exception = env->exception;

  env->exception = NULL;

  return NULL;
}

int
js_define_class(js_env_t *env, const char *name, size_t len, js_function_cb constructor, void *data, js_property_descriptor_t const properties[], size_t properties_len, js_value_t **result) {
  if (env->exception) return js__error(env);

  int err;

  JSStringRef ref;

  JSObjectRef class = JSObjectMakeConstructor(env->context, NULL, js__on_constructor_call);

  JSObjectRef prototype = JSObjectMake(env->context, NULL, NULL);

  JSObjectSetPrototype(env->context, prototype, JSObjectGetPrototype(env->context, class));

  JSObjectSetPrototype(env->context, class, prototype);

  ref = JSStringCreateWithUTF8CString("constructor");

  JSObjectSetProperty(
    env->context,
    prototype,
    ref,
    class,
    kJSPropertyAttributeReadOnly | kJSPropertyAttributeDontDelete,
    &env->exception
  );

  JSStringRelease(ref);

  if (env->exception) return js__propagate_exception(env);

  size_t instance_properties_len = 0;
  size_t static_properties_len = 0;

  for (size_t i = 0; i < properties_len; i++) {
    const js_property_descriptor_t *property = &properties[i];

    if ((property->attributes & js_static) == 0) {
      instance_properties_len++;
    } else {
      static_properties_len++;
    }
  }

  if (instance_properties_len) {
    js_property_descriptor_t *instance_properties = malloc(sizeof(js_property_descriptor_t) * instance_properties_len);

    for (size_t i = 0, j = 0; i < properties_len; i++) {
      const js_property_descriptor_t *property = &properties[i];

      if ((property->attributes & js_static) == 0) {
        instance_properties[j++] = *property;
      }
    }

    err = js_define_properties(env, (js_value_t *) prototype, instance_properties, instance_properties_len);

    free(instance_properties);

    if (err < 0) return err;
  }

  if (static_properties_len) {
    js_property_descriptor_t *static_properties = malloc(sizeof(js_property_descriptor_t) * static_properties_len);

    for (size_t i = 0, j = 0; i < properties_len; i++) {
      const js_property_descriptor_t *property = &properties[i];

      if ((property->attributes & js_static) != 0) {
        static_properties[j++] = *property;
      }
    }

    err = js_define_properties(env, (js_value_t *) class, static_properties, static_properties_len);

    free(static_properties);

    if (err < 0) return err;
  }

  js_callback_t *callback = malloc(sizeof(js_callback_t));

  callback->env = env;
  callback->cb = constructor;
  callback->data = data;

  JSObjectRef external = JSObjectMake(env->context, env->classes.function, (void *) callback);

  ref = JSStringCreateWithUTF8CString("__native_constructor");

  JSObjectSetProperty(
    env->context,
    class,
    ref,
    external,
    kJSPropertyAttributeReadOnly | kJSPropertyAttributeDontEnum | kJSPropertyAttributeDontDelete,
    &env->exception
  );

  JSStringRelease(ref);

  if (env->exception) return js__propagate_exception(env);

  *result = (js_value_t *) class;

  js__attach_to_handle_scope(env, env->scope, class);

  return 0;
}

int
js_define_properties(js_env_t *env, js_value_t *object, js_property_descriptor_t const properties[], size_t properties_len) {
  if (env->exception) return js__error(env);

  int err;

  for (size_t i = 0; i < properties_len; i++) {
    const js_property_descriptor_t *property = &properties[i];

    int flags = kJSPropertyAttributeNone;

    if ((property->attributes & js_writable) == 0 && property->getter == NULL && property->setter == NULL) {
      flags |= kJSPropertyAttributeReadOnly;
    }

    if ((property->attributes & js_enumerable) == 0) {
      flags |= kJSPropertyAttributeDontEnum;
    }

    if ((property->attributes & js_configurable) == 0) {
      flags |= kJSPropertyAttributeDontDelete;
    }

    JSValueRef value;

    if (property->getter || property->setter) {
      if (property->getter) {
        js_value_t *fn;
        err = js_create_function(env, "fn", -1, property->getter, property->data, &fn);
        if (err < 0) return err;
      }

      if (property->setter) {
        js_value_t *fn;
        err = js_create_function(env, "fn", -1, property->setter, property->data, &fn);
        if (err < 0) return err;
      }

      return js__error(env);
    } else if (property->method) {
      js_value_t *fn;
      err = js_create_function(env, "fn", -1, property->method, property->data, &fn);
      if (err < 0) return err;

      value = (JSValueRef) fn;
    } else {
      value = (JSValueRef) property->value;
    }

    env->depth++;

    JSObjectSetPropertyForKey(env->context, (JSObjectRef) object, (JSValueRef) property->name, value, flags, &env->exception);

    env->depth--;

    if (env->exception) return js__propagate_call_exception(env, env->exception);
    else js__clear_termination_exception(env);
  }

  return 0;
}

static void
js__on_wrap_finalize(JSObjectRef external) {
  js_finalizer_t *finalizer = (js_finalizer_t *) JSObjectGetPrivate(external);

  if (finalizer == NULL) return;

  if (finalizer->finalize_cb) {
    js__finalize(finalizer->env, finalizer->finalize_cb, finalizer->data, finalizer->finalize_hint);
  }

  free(finalizer);
}

static bool
js__is_own_property(js_env_t *env, JSObjectRef object, JSStringRef name, JSValueRef value, JSValueRef *exception) {
  JSValueRef prototype = JSObjectGetPrototype(env->context, object);

  if (!JSValueIsObject(env->context, prototype)) return true;

  env->depth++;

  JSValueRef inherited = JSObjectGetProperty(env->context, (JSObjectRef) prototype, name, exception);

  env->depth--;

  if (*exception) return false;

  return !JSValueIsStrictEqual(env->context, value, inherited);
}

int
js_wrap(js_env_t *env, js_value_t *object, void *data, js_finalize_cb finalize_cb, void *finalize_hint, js_ref_t **result) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString("__native_external");

  JSValueRef wrapped = JSObjectGetProperty(env->context, (JSObjectRef) object, ref, &env->exception);

  if (env->exception) {
    JSStringRelease(ref);

    return js__propagate_exception(env);
  }

  bool exists = JSValueIsObjectOfClass(env->context, wrapped, env->classes.wrap) &&
                js__is_own_property(env, (JSObjectRef) object, ref, wrapped, &env->exception) &&
                JSObjectGetPrivate((JSObjectRef) wrapped) != NULL;

  if (env->exception) {
    JSStringRelease(ref);

    return js__propagate_exception(env);
  }

  if (exists) {
    JSStringRelease(ref);

    js_throw_errorf(env, NULL, "Object is already wrapped");

    return js__error(env);
  }

  js_finalizer_t *finalizer = malloc(sizeof(js_finalizer_t));

  finalizer->env = env;
  finalizer->data = data;
  finalizer->finalize_cb = finalize_cb;
  finalizer->finalize_hint = finalize_hint;

  JSObjectRef external = JSObjectMake(env->context, env->classes.wrap, NULL);

  JSObjectSetProperty(
    env->context,
    (JSObjectRef) object,
    ref,
    external,
    kJSPropertyAttributeDontEnum | kJSPropertyAttributeDontDelete,
    &env->exception
  );

  if (env->exception) {
    JSStringRelease(ref);

    free(finalizer);

    return js__propagate_exception(env);
  }

  JSValueRef installed = JSObjectGetProperty(env->context, (JSObjectRef) object, ref, &env->exception);

  JSStringRelease(ref);

  if (env->exception) {
    free(finalizer);

    return js__propagate_exception(env);
  }

  if (!JSValueIsStrictEqual(env->context, installed, external)) {
    free(finalizer);

    js_throw_errorf(env, NULL, "Object could not be wrapped");

    return js__error(env);
  }

  JSObjectSetPrivate(external, (void *) finalizer);

  if (result) return js_create_reference(env, object, 0, result);

  return 0;
}

int
js_unwrap(js_env_t *env, js_value_t *object, void **result) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString("__native_external");

  JSValueRef external = JSObjectGetProperty(env->context, (JSObjectRef) object, ref, &env->exception);

  if (env->exception) {
    JSStringRelease(ref);

    return js__propagate_exception(env);
  }

  bool wrapped = JSValueIsObjectOfClass(env->context, external, env->classes.wrap) &&
                 js__is_own_property(env, (JSObjectRef) object, ref, external, &env->exception);

  JSStringRelease(ref);

  if (env->exception) return js__propagate_exception(env);

  if (!wrapped) {
    js_throw_type_error(env, NULL, "Object is not wrapped");

    return js__error(env);
  }

  js_finalizer_t *finalizer = (js_finalizer_t *) JSObjectGetPrivate((JSObjectRef) external);

  if (finalizer == NULL) {
    js_throw_type_error(env, NULL, "Object is not wrapped");

    return js__error(env);
  }

  *result = finalizer->data;

  return 0;
}

int
js_remove_wrap(js_env_t *env, js_value_t *object, void **result) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString("__native_external");

  JSValueRef external = JSObjectGetProperty(env->context, (JSObjectRef) object, ref, &env->exception);

  if (env->exception) {
    JSStringRelease(ref);

    return js__propagate_exception(env);
  }

  bool wrapped = JSValueIsObjectOfClass(env->context, external, env->classes.wrap) &&
                 js__is_own_property(env, (JSObjectRef) object, ref, external, &env->exception);

  JSStringRelease(ref);

  if (env->exception) return js__propagate_exception(env);

  if (!wrapped) {
    js_throw_type_error(env, NULL, "Object is not wrapped");

    return js__error(env);
  }

  js_finalizer_t *finalizer = (js_finalizer_t *) JSObjectGetPrivate((JSObjectRef) external);

  if (finalizer == NULL) {
    js_throw_type_error(env, NULL, "Object is not wrapped");

    return js__error(env);
  }

  if (result) *result = finalizer->data;

  JSObjectSetPrivate((JSObjectRef) external, NULL);

  free(finalizer);

  return 0;
}

static JSValueRef
js__on_delegate_get_property(JSContextRef context, JSObjectRef object, JSStringRef property, JSValueRef *exception) {
  js_delegate_t *delegate = (js_delegate_t *) JSObjectGetPrivate(object);

  js_env_t *env = delegate->env;

  if (delegate->callbacks.has) {
    int native = js__enter_native(env);

    bool exists = delegate->callbacks.has(
      env,
      (js_value_t *) JSValueMakeString(context, property),
      delegate->data
    );

    js__exit_native(env, native);

    if (env->exception) *exception = env->exception;

    env->exception = NULL;

    if (!exists) return NULL;
  }

  if (delegate->callbacks.get) {
    int native = js__enter_native(env);

    js_value_t *result = delegate->callbacks.get(
      env,
      (js_value_t *) JSValueMakeString(context, property),
      delegate->data
    );

    js__exit_native(env, native);

    if (env->exception) *exception = env->exception;

    env->exception = NULL;

    return (JSValueRef) result;
  }

  return NULL;
}

static bool
js__on_delegate_set_property(JSContextRef context, JSObjectRef object, JSStringRef property, JSValueRef value, JSValueRef *exception) {
  js_delegate_t *delegate = (js_delegate_t *) JSObjectGetPrivate(object);

  js_env_t *env = delegate->env;

  if (delegate->callbacks.set) {
    int native = js__enter_native(env);

    bool success = delegate->callbacks.set(
      env,
      (js_value_t *) JSValueMakeString(context, property),
      (js_value_t *) value,
      delegate->data
    );

    js__exit_native(env, native);

    if (env->exception) *exception = env->exception;

    env->exception = NULL;

    return success;
  }

  return false;
}

static bool
js__on_delegate_delete_property(JSContextRef context, JSObjectRef object, JSStringRef property, JSValueRef *exception) {
  js_delegate_t *delegate = (js_delegate_t *) JSObjectGetPrivate(object);

  js_env_t *env = delegate->env;

  if (delegate->callbacks.delete_property) {
    int native = js__enter_native(env);

    bool success = delegate->callbacks.delete_property(
      env,
      (js_value_t *) JSValueMakeString(context, property),
      delegate->data
    );

    js__exit_native(env, native);

    if (env->exception) *exception = env->exception;

    env->exception = NULL;

    return success;
  }

  return false;
}

static void
js__on_delegate_get_property_names(JSContextRef context, JSObjectRef object, JSPropertyNameAccumulatorRef properties) {
  js_delegate_t *delegate = (js_delegate_t *) JSObjectGetPrivate(object);

  js_env_t *env = delegate->env;

  if (delegate->callbacks.own_keys) {
    int native = js__enter_native(env);

    js_value_t *result = delegate->callbacks.own_keys(env, delegate->data);

    if (env->exception) {
      js__exit_native(env, native);

      return;
    }

    int err;

    // The exceptions cannot be reported to JavaScriptCore, so they are left
    // pending on the environment.
    uint32_t len;
    err = js_get_array_length(env, result, &len);

    for (size_t i = 0; err == 0 && i < len; i++) {
      js_value_t *name;
      err = js_get_element(env, result, i, &name);

      if (err < 0) break;

      JSStringRef ref = JSValueToStringCopy(env->context, (JSValueRef) name, NULL);

      if (ref == NULL) break;

      JSPropertyNameAccumulatorAddName(properties, ref);

      JSStringRelease(ref);
    }

    js__exit_native(env, native);
  }
}

static void
js__on_delegate_finalize(JSObjectRef object) {
  js_delegate_t *delegate = (js_delegate_t *) JSObjectGetPrivate(object);

  if (delegate->finalize_cb) {
    js__finalize(delegate->env, delegate->finalize_cb, delegate->data, delegate->finalize_hint);
  }

  free(delegate);
}

int
js_create_delegate(js_env_t *env, const js_delegate_callbacks_t *callbacks, void *data, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result) {
  // Allow continuing even with a pending exception

  js_delegate_t *delegate = malloc(sizeof(js_delegate_t));

  delegate->env = env;
  delegate->data = data;
  delegate->finalize_cb = finalize_cb;
  delegate->finalize_hint = finalize_hint;

  memcpy(&delegate->callbacks, callbacks, sizeof(js_delegate_callbacks_t));

  JSObjectRef object = JSObjectMake(env->context, env->classes.delegate, delegate);

  *result = (js_value_t *) object;

  js__attach_to_handle_scope(env, env->scope, object);

  return 0;
}

static void
js__on_finalizer_finalize(JSObjectRef external) {
  js_finalizer_list_t *next = (js_finalizer_list_t *) JSObjectGetPrivate(external);
  js_finalizer_list_t *prev;

  while (next) {
    js_finalizer_t *finalizer = &next->finalizer;

    if (finalizer->finalize_cb) {
      js__finalize(finalizer->env, finalizer->finalize_cb, finalizer->data, finalizer->finalize_hint);
    }

    prev = next;
    next = next->next;

    free(prev);
  }
}

int
js_add_finalizer(js_env_t *env, js_value_t *object, void *data, js_finalize_cb finalize_cb, void *finalize_hint, js_ref_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSStringRef ref = JSStringCreateWithUTF8CString("__native_finalizer");

  env->depth++;

  JSValueRef existing = JSObjectGetProperty(env->context, (JSObjectRef) object, ref, &exception);

  JSObjectRef external = NULL;

  if (exception == NULL) {
    bool exists = JSValueIsObjectOfClass(env->context, existing, env->classes.finalizer) &&
                  js__is_own_property(env, (JSObjectRef) object, ref, existing, &exception);

    if (exists) external = (JSObjectRef) existing;
  }

  if (exception == NULL && external == NULL) {
    external = JSObjectMake(env->context, env->classes.finalizer, NULL);

    JSObjectSetProperty(
      env->context,
      (JSObjectRef) object,
      ref,
      external,
      kJSPropertyAttributeDontEnum | kJSPropertyAttributeDontDelete,
      &exception
    );

    JSValueRef installed = NULL;

    if (exception == NULL) installed = JSObjectGetProperty(env->context, (JSObjectRef) object, ref, &exception);

    if (exception == NULL && !JSValueIsStrictEqual(env->context, installed, external)) external = NULL;
  }

  env->depth--;

  JSStringRelease(ref);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  if (external) {
    js_finalizer_list_t *prev = malloc(sizeof(js_finalizer_list_t));

    js_finalizer_t *finalizer = &prev->finalizer;

    finalizer->env = env;
    finalizer->data = data;
    finalizer->finalize_cb = finalize_cb;
    finalizer->finalize_hint = finalize_hint;

    prev->next = (js_finalizer_list_t *) JSObjectGetPrivate(external);

    JSObjectSetPrivate(external, (void *) prev);
  }

  if (result) return js_create_reference(env, object, 0, result);

  return 0;
}

static void
js__on_type_tag_finalize(JSObjectRef external) {
  js_type_tag_t *tag = (js_type_tag_t *) JSObjectGetPrivate(external);

  free(tag);
}

int
js_add_type_tag(js_env_t *env, js_value_t *object, const js_type_tag_t *tag) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString("__native_type_tag");

  JSValueRef tagged = JSObjectGetProperty(env->context, (JSObjectRef) object, ref, &env->exception);

  if (env->exception) {
    JSStringRelease(ref);

    return js__propagate_exception(env);
  }

  bool exists = JSValueIsObjectOfClass(env->context, tagged, env->classes.type_tag) &&
                js__is_own_property(env, (JSObjectRef) object, ref, tagged, &env->exception);

  if (env->exception) {
    JSStringRelease(ref);

    return js__propagate_exception(env);
  }

  if (exists) {
    JSStringRelease(ref);

    js_throw_errorf(env, NULL, "Object is already type tagged");

    return js__error(env);
  }

  js_type_tag_t *existing = malloc(sizeof(js_type_tag_t));

  existing->lower = tag->lower;
  existing->upper = tag->upper;

  JSObjectRef external = JSObjectMake(env->context, env->classes.type_tag, (void *) existing);

  JSObjectSetProperty(
    env->context,
    (JSObjectRef) object,
    ref,
    external,
    kJSPropertyAttributeDontEnum | kJSPropertyAttributeDontDelete,
    &env->exception
  );

  if (env->exception) {
    JSStringRelease(ref);

    return js__propagate_exception(env);
  }

  JSValueRef installed = JSObjectGetProperty(env->context, (JSObjectRef) object, ref, &env->exception);

  JSStringRelease(ref);

  if (env->exception) return js__propagate_exception(env);

  if (!JSValueIsStrictEqual(env->context, installed, external)) {
    js_throw_errorf(env, NULL, "Object could not be type tagged");

    return js__error(env);
  }

  return 0;
}

int
js_check_type_tag(js_env_t *env, js_value_t *object, const js_type_tag_t *tag, bool *result) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString("__native_type_tag");

  JSValueRef external = JSObjectGetProperty(env->context, (JSObjectRef) object, ref, &env->exception);

  if (env->exception) {
    JSStringRelease(ref);

    return js__propagate_exception(env);
  }

  bool tagged = JSValueIsObjectOfClass(env->context, external, env->classes.type_tag) &&
                js__is_own_property(env, (JSObjectRef) object, ref, external, &env->exception);

  JSStringRelease(ref);

  if (env->exception) return js__propagate_exception(env);

  *result = false;

  if (tagged) {
    js_type_tag_t *existing = (js_type_tag_t *) JSObjectGetPrivate((JSObjectRef) external);

    *result = existing != NULL && existing->lower == tag->lower && existing->upper == tag->upper;
  }

  return 0;
}

int
js_create_int32(js_env_t *env, int32_t value, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef number = JSValueMakeNumber(env->context, (double) value);

  *result = (js_value_t *) number;

  js__attach_to_handle_scope(env, env->scope, number);

  return 0;
}

int
js_create_uint32(js_env_t *env, uint32_t value, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef number = JSValueMakeNumber(env->context, (double) value);

  *result = (js_value_t *) number;

  js__attach_to_handle_scope(env, env->scope, number);

  return 0;
}

int
js_create_int64(js_env_t *env, int64_t value, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef number = JSValueMakeNumber(env->context, (double) value);

  *result = (js_value_t *) number;

  js__attach_to_handle_scope(env, env->scope, number);

  return 0;
}

int
js_create_double(js_env_t *env, double value, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef number = JSValueMakeNumber(env->context, value);

  *result = (js_value_t *) number;

  js__attach_to_handle_scope(env, env->scope, number);

  return 0;
}

int
js_create_bigint_int64(js_env_t *env, int64_t value, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSValueRef bigint = NULL;

  if (__builtin_available(macOS 15.0, iOS 18.0, *)) {
    bigint = JSBigIntCreateWithInt64(env->context, value, &exception);
  } else {
    JSValueRef argv[] = {JSValueMakeNumber(env->context, (double) value)};

    env->depth++;

    JSObjectRef constructor = js__get_global_constructor(env, "BigInt", &exception);

    if (constructor) bigint = JSObjectCallAsFunction(env->context, constructor, NULL, 1, argv, &exception);

    env->depth--;
  }

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = (js_value_t *) bigint;

  js__attach_to_handle_scope(env, env->scope, bigint);

  return 0;
}

int
js_create_bigint_uint64(js_env_t *env, uint64_t value, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSValueRef bigint = NULL;

  if (__builtin_available(macOS 15.0, iOS 18.0, *)) {
    bigint = JSBigIntCreateWithUInt64(env->context, value, &exception);
  } else {
    JSValueRef argv[] = {JSValueMakeNumber(env->context, (double) value)};

    env->depth++;

    JSObjectRef constructor = js__get_global_constructor(env, "BigInt", &exception);

    if (constructor) bigint = JSObjectCallAsFunction(env->context, constructor, NULL, 1, argv, &exception);

    env->depth--;
  }

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = (js_value_t *) bigint;

  js__attach_to_handle_scope(env, env->scope, bigint);

  return 0;
}

int
js_create_bigint_words(js_env_t *env, int sign, const uint64_t *words, size_t len, js_value_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

static inline int
js__check_string_length(js_env_t *env, size_t len) {
  if (len == (size_t) -1 || len <= INT_MAX) return 0;

  js_throw_range_error(env, NULL, "Invalid string length");

  return js__error(env);
}

int
js_create_string_utf8(js_env_t *env, const utf8_t *str, size_t len, js_value_t **result) {
  // Allow continuing even with a pending exception

  int err;

  err = js__check_string_length(env, len);
  if (err < 0) return err;

  JSStringRef ref;

  if (len == (size_t) -1) len = strlen((char *) str);

  size_t utf16_len = utf16_length_from_utf8(str, len);

  utf16_t *utf16 = malloc(utf16_len * sizeof(utf16_t));

  utf8_convert_to_utf16le(str, len, utf16);

  ref = JSStringCreateWithCharacters(utf16, utf16_len);

  free(utf16);

  JSValueRef string = JSValueMakeString(env->context, ref);

  *result = (js_value_t *) string;

  JSStringRelease(ref);

  js__attach_to_handle_scope(env, env->scope, string);

  return 0;
}

int
js_create_string_utf16le(js_env_t *env, const utf16_t *str, size_t len, js_value_t **result) {
  // Allow continuing even with a pending exception

  int err;

  err = js__check_string_length(env, len);
  if (err < 0) return err;

  JSStringRef ref;

  if (len == (size_t) -1) len = wcslen((wchar_t *) str);

  ref = JSStringCreateWithCharacters(str, len);

  JSValueRef string = JSValueMakeString(env->context, ref);

  *result = (js_value_t *) string;

  JSStringRelease(ref);

  js__attach_to_handle_scope(env, env->scope, string);

  return 0;
}

int
js_create_string_latin1(js_env_t *env, const latin1_t *str, size_t len, js_value_t **result) {
  // Allow continuing even with a pending exception

  int err;

  err = js__check_string_length(env, len);
  if (err < 0) return err;

  JSStringRef ref;

  if (len == (size_t) -1) len = strlen((char *) str);

  size_t utf16_len = utf16_length_from_latin1(str, len);

  utf16_t *utf16 = malloc(utf16_len * sizeof(utf16_t));

  latin1_convert_to_utf16le(str, len, utf16);

  ref = JSStringCreateWithCharacters(utf16, utf16_len);

  free(utf16);

  JSValueRef string = JSValueMakeString(env->context, ref);

  *result = (js_value_t *) string;

  JSStringRelease(ref);

  js__attach_to_handle_scope(env, env->scope, string);

  return 0;
}

int
js_create_external_string_utf8(js_env_t *env, utf8_t *str, size_t len, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result, bool *copied) {
  // Allow continuing even with a pending exception

  int err;
  err = js_create_string_utf8(env, str, len, result);
  if (err < 0) return err;

  if (copied) *copied = true;

  if (finalize_cb) finalize_cb(env, str, finalize_hint);

  return 0;
}

int
js_create_external_string_utf16le(js_env_t *env, utf16_t *str, size_t len, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result, bool *copied) {
  // Allow continuing even with a pending exception

  int err;
  err = js_create_string_utf16le(env, str, len, result);
  if (err < 0) return err;

  if (copied) *copied = true;

  if (finalize_cb) finalize_cb(env, str, finalize_hint);

  return 0;
}

int
js_create_external_string_latin1(js_env_t *env, latin1_t *str, size_t len, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result, bool *copied) {
  // Allow continuing even with a pending exception

  int err;
  err = js_create_string_latin1(env, str, len, result);
  if (err < 0) return err;

  if (copied) *copied = true;

  if (finalize_cb) finalize_cb(env, str, finalize_hint);

  return 0;
}

int
js_create_property_key_utf8(js_env_t *env, const utf8_t *str, size_t len, js_value_t **result) {
  return js_create_string_utf8(env, str, len, result);
}

int
js_create_property_key_utf16le(js_env_t *env, const utf16_t *str, size_t len, js_value_t **result) {
  return js_create_string_utf16le(env, str, len, result);
}

int
js_create_property_key_latin1(js_env_t *env, const latin1_t *str, size_t len, js_value_t **result) {
  return js_create_string_latin1(env, str, len, result);
}

int
js_create_symbol(js_env_t *env, js_value_t *description, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSStringRef ref = JSValueToStringCopy(env->context, (JSValueRef) description, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  JSValueRef symbol = JSValueMakeSymbol(env->context, ref);

  *result = (js_value_t *) symbol;

  JSStringRelease(ref);

  js__attach_to_handle_scope(env, env->scope, symbol);

  return 0;
}

int
js_symbol_for(js_env_t *env, const char *description, size_t len, js_value_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_create_object(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSObjectRef object = JSObjectMake(env->context, NULL, NULL);

  *result = (js_value_t *) object;

  js__attach_to_handle_scope(env, env->scope, object);

  return 0;
}

int
js_create_object_with_prototype(js_env_t *env, js_value_t *prototype, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSObjectRef object = JSObjectMake(env->context, NULL, NULL);

  JSObjectSetPrototype(env->context, object, (JSValueRef) prototype);

  *result = (js_value_t *) object;

  js__attach_to_handle_scope(env, env->scope, object);

  return 0;
}

int
js_create_object_with_properties(js_env_t *env, js_value_t *prototype, js_value_t *const property_names[], js_value_t *const property_values[], size_t property_count, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSObjectRef object = JSObjectMake(env->context, NULL, NULL);

  JSObjectSetPrototype(env->context, object, (JSValueRef) prototype);

  JSValueRef exception = NULL;

  env->depth++;

  for (size_t i = 0; i < property_count && exception == NULL; i++) {
    JSObjectSetPropertyForKey(env->context, object, (JSValueRef) property_names[i], (JSValueRef) property_values[i], kJSPropertyAttributeNone, &exception);
  }

  env->depth--;

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = (js_value_t *) object;

  js__attach_to_handle_scope(env, env->scope, object);

  return 0;
}

static void
js__on_function_finalize(JSObjectRef external) {
  js_callback_t *callback = (js_callback_t *) JSObjectGetPrivate(external);

  free(callback);
}

static JSValueRef
js__on_function_call(JSContextRef context, JSObjectRef function, JSObjectRef receiver, size_t argc, const JSValueRef argv[], JSValueRef *exception) {
  int err;

  js_env_t *env = js__get_env(context);

  int native = js__enter_native(env);

  JSStringRef ref = JSStringCreateWithUTF8CString("__native_function");

  JSValueRef external = JSObjectGetProperty(context, function, ref, exception);

  JSStringRelease(ref);

  if (external == NULL) {
    js__exit_native(env, native);

    return NULL;
  }

  js_callback_t *callback = (js_callback_t *) JSObjectGetPrivate((JSObjectRef) external);

  js_callback_info_t callback_info = {
    .callback = callback,
    .argc = argc,
    .argv = argv,
    .receiver = receiver,
    .new_target = JSValueMakeUndefined(env->context),
  };

  js_handle_scope_t *scope;
  err = js_open_handle_scope(env, &scope);
  assert(err == 0);

  js_value_t *result = callback->cb(env, &callback_info);

  err = js_close_handle_scope(env, scope);
  assert(err == 0);

  js__exit_native(env, native);

  JSValueRef value;

  if (result == NULL) value = JSValueMakeUndefined(env->context);
  else value = (JSValueRef) result;

  if (env->exception == NULL) return value;

  *exception = env->exception;

  env->exception = NULL;

  return NULL;
}

int
js_create_function(js_env_t *env, const char *name, size_t len, js_function_cb cb, void *data, js_value_t **result) {
  if (env->exception) return js__error(env);

  JSStringRef ref;

  if (name == NULL) {
    ref = NULL;
  } else if (len == (size_t) -1) {
    ref = JSStringCreateWithUTF8CString(name);
  } else {
    char *copy = strndup(name, len);

    ref = JSStringCreateWithUTF8CString(copy);

    free(copy);
  }

  JSObjectRef function = JSObjectMakeFunctionWithCallback(env->context, ref, js__on_function_call);

  if (ref) JSStringRelease(ref);

  js_callback_t *callback = malloc(sizeof(js_callback_t));

  callback->env = env;
  callback->cb = cb;
  callback->data = data;

  JSObjectRef external = JSObjectMake(env->context, env->classes.function, (void *) callback);

  ref = JSStringCreateWithUTF8CString("__native_function");

  JSObjectSetProperty(
    env->context,
    function,
    ref,
    external,
    kJSPropertyAttributeReadOnly | kJSPropertyAttributeDontEnum | kJSPropertyAttributeDontDelete,
    &env->exception
  );

  JSStringRelease(ref);

  if (env->exception) return js__propagate_exception(env);

  *result = (js_value_t *) function;

  js__attach_to_handle_scope(env, env->scope, function);

  return 0;
}

int
js_compile_function(js_env_t *env, const char *name, size_t name_len, const char *file, size_t file_len, js_value_t *const args[], size_t args_len, int offset, js_value_t *source, js_value_t **result) {
  if (env->exception) return js__error(env);

  JSStringRef name_ref, file_ref;

  if (name == NULL) {
    name_ref = NULL;
  } else if (name_len == (size_t) -1) {
    name_ref = JSStringCreateWithUTF8CString(name);
  } else {
    char *copy = strndup(name, name_len);

    name_ref = JSStringCreateWithUTF8CString(copy);

    free(copy);
  }

  if (file == NULL) {
    file_ref = NULL;
  } else if (file_len == (size_t) -1) {
    file_ref = JSStringCreateWithUTF8CString(file);
  } else {
    char *copy = strndup(file, file_len);

    file_ref = JSStringCreateWithUTF8CString(copy);

    free(copy);
  }

  JSStringRef *arg_refs = malloc(sizeof(JSStringRef) * args_len);

  for (int i = 0; i < args_len; i++) {
    arg_refs[i] = JSValueToStringCopy(env->context, (JSValueRef) args[i], NULL);
  }

  JSStringRef source_ref = JSValueToStringCopy(env->context, (JSValueRef) source, NULL);

  JSObjectRef function = JSObjectMakeFunction(env->context, name_ref, args_len, arg_refs, source_ref, file_ref, offset, &env->exception);

  if (env->exception == NULL) {
    JSStringRef length_ref = JSStringCreateWithUTF8CString("length");

    JSValueRef length = JSObjectGetProperty(env->context, function, length_ref, NULL);

    JSStringRelease(length_ref);

    if (JSValueToNumber(env->context, length, NULL) != (double) args_len) {
      js_throw_error(env, NULL, "Could not compile function");
    }
  }

  if (env->exception == NULL) {
    // Mint a unique identifier for the function and stash it on the function so
    // it can be recovered as the referrer of any dynamic import().

    JSValueRef id = JSValueMakeSymbol(env->context, file_ref);

    JSObjectSetPropertyForKey(
      env->context,
      function,
      env->function_id_key,
      id,
      kJSPropertyAttributeReadOnly | kJSPropertyAttributeDontEnum | kJSPropertyAttributeDontDelete,
      &env->exception
    );
  }

  if (name_ref) JSStringRelease(name_ref);
  if (file_ref) JSStringRelease(file_ref);

  for (int i = 0; i < args_len; i++) {
    JSStringRelease(arg_refs[i]);
  }

  JSStringRelease(source_ref);

  if (env->exception) return js__propagate_exception(env);

  *result = (js_value_t *) function;

  js__attach_to_handle_scope(env, env->scope, function);

  return 0;
}

int
js_compile_function_with_code_cache(js_env_t *env, const char *name, size_t name_len, const char *file, size_t file_len, js_value_t *const args[], size_t args_len, int offset, js_value_t *source, const void *cached_data, size_t cached_data_len, bool *cache_rejected, js_value_t **result) {
  if (cache_rejected) *cache_rejected = cached_data != NULL;

  return js_compile_function(env, name, name_len, file, file_len, args, args_len, offset, source, result);
}

int
js_create_function_code_cache(js_env_t *env, js_value_t *function, const void **data, size_t *len, js_code_cache_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_create_function_with_source(js_env_t *env, const char *name, size_t name_len, const char *file, size_t file_len, js_value_t *const args[], size_t args_len, int offset, js_value_t *source, js_value_t **result) {
  return js_compile_function(env, name, name_len, file, file_len, args, args_len, offset, source, result);
}

// https://bugs.webkit.org/show_bug.cgi?id=261600
int
js_on_function_dynamic_import(js_env_t *env, js_value_t *function, js_dynamic_import_cb cb, void *data) {
  return 0;
}

int
js_create_typed_function(js_env_t *env, const char *name, size_t len, js_function_cb cb, const js_callback_signature_t *signature, const void *address, void *data, js_value_t **result) {
  return js_create_function(env, name, len, cb, data, result);
}

int
js_get_function_id(js_env_t *env, js_value_t *function, js_value_t **result) {
  // Allow continuing even with a pending exception

  // Recover the identifier stamped onto the function at creation time.
  // Functions not compiled with `js_create_function_with_source()` carry no
  // identifier of their own and are attributed to the environment's default
  // identifier.

  JSValueRef exception = NULL;

  JSValueRef id = JSObjectGetPropertyForKey(env->context, (JSObjectRef) function, env->function_id_key, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  if (!JSValueIsSymbol(env->context, id)) id = js__default_module_id(env);

  *result = (js_value_t *) id;

  js__attach_to_handle_scope(env, env->scope, id);

  return 0;
}

int
js_create_array(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSObjectRef array = JSObjectMakeArray(env->context, 0, NULL, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = (js_value_t *) array;

  js__attach_to_handle_scope(env, env->scope, array);

  return 0;
}

int
js_create_array_with_length(js_env_t *env, size_t len, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSObjectRef array = JSObjectMakeArray(env->context, 0, NULL, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  JSStringRef ref = JSStringCreateWithUTF8CString("length");

  JSObjectSetProperty(env->context, array, ref, JSValueMakeNumber(env->context, (double) len), kJSPropertyAttributeNone, &exception);

  JSStringRelease(ref);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = (js_value_t *) array;

  js__attach_to_handle_scope(env, env->scope, array);

  return 0;
}

int
js_create_array_with_elements(js_env_t *env, js_value_t *const elements[], size_t element_count, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSObjectRef array = JSObjectMakeArray(env->context, element_count, (const JSValueRef *) elements, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = (js_value_t *) array;

  js__attach_to_handle_scope(env, env->scope, array);

  return 0;
}

static void
js__on_external_finalize(JSObjectRef external) {
  js_finalizer_t *finalizer = (js_finalizer_t *) JSObjectGetPrivate(external);

  if (finalizer->finalize_cb) {
    js__finalize(finalizer->env, finalizer->finalize_cb, finalizer->data, finalizer->finalize_hint);
  }

  free(finalizer);
}

int
js_create_external(js_env_t *env, void *data, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result) {
  // Allow continuing even with a pending exception

  js_finalizer_t *finalizer = malloc(sizeof(js_finalizer_t));

  finalizer->env = env;
  finalizer->data = data;
  finalizer->finalize_cb = finalize_cb;
  finalizer->finalize_hint = finalize_hint;

  JSObjectRef external = JSObjectMake(env->context, env->classes.external, (void *) finalizer);

  *result = (js_value_t *) external;

  js__attach_to_handle_scope(env, env->scope, external);

  return 0;
}

int
js_create_date(js_env_t *env, double time, js_value_t **result) {
  if (env->exception) return js__error(env);

  JSValueRef argv[] = {JSValueMakeNumber(env->context, time)};

  JSObjectRef date = JSObjectMakeDate(env->context, 1, argv, &env->exception);

  if (env->exception) return js__propagate_exception(env);

  *result = (js_value_t *) date;

  js__attach_to_handle_scope(env, env->scope, date);

  return 0;
}

static inline int
js__set_code(js_env_t *env, JSObjectRef error, JSValueRef code) {
  JSValueRef exception = NULL;

  JSStringRef ref = JSStringCreateWithUTF8CString("code");

  JSObjectSetProperty(env->context, error, ref, code, kJSPropertyAttributeNone, &exception);

  JSStringRelease(ref);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  return 0;
}

int
js_create_error(js_env_t *env, js_value_t *code, js_value_t *message, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSValueRef argv[] = {(JSValueRef) message};

  JSObjectRef error = JSObjectMakeError(env->context, 1, argv, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  if (code) {
    int err = js__set_code(env, error, (JSValueRef) code);

    if (err < 0) return err;
  }

  *result = (js_value_t *) error;

  js__attach_to_handle_scope(env, env->scope, error);

  return 0;
}

int
js_create_type_error(js_env_t *env, js_value_t *code, js_value_t *message, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSValueRef argv[] = {(JSValueRef) message};

  JSObjectRef error = js__construct_global(env, "TypeError", 1, argv, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  if (code) {
    int err = js__set_code(env, error, (JSValueRef) code);

    if (err < 0) return err;
  }

  *result = (js_value_t *) error;

  js__attach_to_handle_scope(env, env->scope, error);

  return 0;
}

int
js_create_range_error(js_env_t *env, js_value_t *code, js_value_t *message, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSValueRef argv[] = {(JSValueRef) message};

  JSObjectRef error = js__construct_global(env, "RangeError", 1, argv, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  if (code) {
    int err = js__set_code(env, error, (JSValueRef) code);

    if (err < 0) return err;
  }

  *result = (js_value_t *) error;

  js__attach_to_handle_scope(env, env->scope, error);

  return 0;
}

int
js_create_syntax_error(js_env_t *env, js_value_t *code, js_value_t *message, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSValueRef argv[] = {(JSValueRef) message};

  JSObjectRef error = js__construct_global(env, "SyntaxError", 1, argv, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  if (code) {
    int err = js__set_code(env, error, (JSValueRef) code);

    if (err < 0) return err;
  }

  *result = (js_value_t *) error;

  js__attach_to_handle_scope(env, env->scope, error);

  return 0;
}

int
js_create_reference_error(js_env_t *env, js_value_t *code, js_value_t *message, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSValueRef argv[] = {(JSValueRef) message};

  JSObjectRef error = js__construct_global(env, "ReferenceError", 1, argv, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  if (code) {
    int err = js__set_code(env, error, (JSValueRef) code);

    if (err < 0) return err;
  }

  *result = (js_value_t *) error;

  js__attach_to_handle_scope(env, env->scope, error);

  return 0;
}

int
js_get_error_location(js_env_t *env, js_value_t *error, js_error_location_t *result) {
  result->name = (js_value_t *) JSValueMakeUndefined(env->context);
  result->source = (js_value_t *) JSValueMakeUndefined(env->context);
  result->line = 0;
  result->column_start = -1;
  result->column_end = -1;

  return 0;
}

static void
js__destroy_deferred(js_env_t *env, js_deferred_t *deferred) {
  JSValueUnprotect(env->context, deferred->promise);
  JSValueUnprotect(env->context, deferred->resolve);
  JSValueUnprotect(env->context, deferred->reject);

  free(deferred);
}

int
js_create_promise(js_env_t *env, js_deferred_t **deferred, js_value_t **promise) {
  if (env->exception) return js__error(env);

  JSValueRef exception = NULL;

  JSObjectRef resolve, reject;

  JSObjectRef value = JSObjectMakeDeferredPromise(env->context, &resolve, &reject, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  js_deferred_t *result = malloc(sizeof(js_deferred_t));

  result->promise = value;
  result->resolve = resolve;
  result->reject = reject;

  JSValueProtect(env->context, value);
  JSValueProtect(env->context, resolve);
  JSValueProtect(env->context, reject);

  *deferred = result;
  *promise = (js_value_t *) value;

  js__attach_to_handle_scope(env, env->scope, value);

  return 0;
}

int
js_resolve_deferred(js_env_t *env, js_deferred_t *deferred, js_value_t *resolution) {
  if (env->exception) return js__error(env);

  JSValueRef argv[] = {(JSValueRef) resolution};

  JSValueRef exception = NULL;

  // Resolving with a thenable reads its `then` property, which may run
  // JavaScript.
  env->depth++;

  JSObjectCallAsFunction(env->context, deferred->resolve, NULL, 1, argv, &exception);

  env->depth--;

  js__destroy_deferred(env, deferred);

  if (exception) return js__propagate_call_exception(env, exception);
  else js__clear_termination_exception(env);

  return 0;
}

int
js_reject_deferred(js_env_t *env, js_deferred_t *deferred, js_value_t *resolution) {
  if (env->exception) return js__error(env);

  // The engine reports unhandled rejections only once its microtask queue is
  // drained, so the snapshot is captured here instead.
  if (env->callbacks.unhandled_rejection) js__push_rejection(env, deferred->promise);

  JSValueRef argv[] = {(JSValueRef) resolution};

  JSValueRef exception = NULL;

  env->depth++;

  JSObjectCallAsFunction(env->context, deferred->reject, NULL, 1, argv, &exception);

  env->depth--;

  // Outside of a call into JavaScript, the queue was drained as the call above
  // returned, so every rejection so far has been reported or handled.
  if (env->depth == 0) js__clear_rejections(env);

  js__destroy_deferred(env, deferred);

  if (exception) return js__propagate_call_exception(env, exception);
  else js__clear_termination_exception(env);

  return 0;
}

// https://bugs.webkit.org/show_bug.cgi?id=250554
int
js_get_promise_state(js_env_t *env, js_value_t *promise, js_promise_state_t *result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

// https://bugs.webkit.org/show_bug.cgi?id=250554
int
js_get_promise_result(js_env_t *env, js_value_t *promise, js_value_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_create_arraybuffer(js_env_t *env, size_t len, void **data, js_value_t **result) {
  if (env->exception) return js__error(env);

  JSObjectRef typedarray = JSObjectMakeTypedArray(env->context, kJSTypedArrayTypeUint8Array, len, &env->exception);

  if (env->exception) return js__propagate_exception(env);

  JSObjectRef arraybuffer = JSObjectGetTypedArrayBuffer(env->context, typedarray, &env->exception);

  if (env->exception) return js__propagate_exception(env);

  *result = (js_value_t *) arraybuffer;

  if (data) {
    *data = JSObjectGetArrayBufferBytesPtr(env->context, arraybuffer, &env->exception);

    if (env->exception) return js__propagate_exception(env);
  }

  js__attach_to_handle_scope(env, env->scope, arraybuffer);

  return 0;
}

static void
js__release_backing_store(js_arraybuffer_backing_store_t *backing_store) {
  if (atomic_fetch_sub(&backing_store->references, 1) != 1) return;

  js_env_t *env = backing_store->env;

  if (env) {
    intrusive_list_remove(&env->backing_stores, &backing_store->list);

    JSValueUnprotect(env->context, backing_store->owner);
  }

  free(backing_store);
}

static void
js__on_backed_arraybuffer_finalize(void *bytes, void *deallocatorContext) {
  js__release_backing_store((js_arraybuffer_backing_store_t *) deallocatorContext);
}

int
js_create_arraybuffer_with_backing_store(js_env_t *env, js_arraybuffer_backing_store_t *backing_store, void **data, size_t *len, js_value_t **result) {
  if (env->exception) return js__error(env);

  if (backing_store->env == NULL) {
    if (len) *len = 0;

    return js_create_arraybuffer(env, 0, data, result);
  }

  atomic_fetch_add(&backing_store->references, 1);

  JSObjectRef arraybuffer = JSObjectMakeArrayBufferWithBytesNoCopy(env->context, backing_store->data, backing_store->len, js__on_backed_arraybuffer_finalize, backing_store, &env->exception);

  if (env->exception) return js__propagate_exception(env);

  *result = (js_value_t *) arraybuffer;

  if (data) {
    *data = backing_store->data;
  }

  if (len) {
    *len = backing_store->len;
  }

  js__attach_to_handle_scope(env, env->scope, arraybuffer);

  return 0;
}

static void
js__on_unsafe_arraybuffer_finalize(void *bytes, void *deallocatorContext) {
  free(bytes);
}

int
js_create_unsafe_arraybuffer(js_env_t *env, size_t len, void **data, js_value_t **result) {
  if (env->exception) return js__error(env);

  void *bytes = malloc(len);

  JSObjectRef arraybuffer = JSObjectMakeArrayBufferWithBytesNoCopy(env->context, bytes, len, js__on_unsafe_arraybuffer_finalize, NULL, &env->exception);

  if (env->exception) return js__propagate_exception(env);

  *result = (js_value_t *) arraybuffer;

  if (data) {
    *data = bytes;
  }

  js__attach_to_handle_scope(env, env->scope, arraybuffer);

  return 0;
}

static void
js__on_external_arraybuffer_finalize(void *bytes, void *deallocatorContext) {
  js_finalizer_t *finalizer = (js_finalizer_t *) deallocatorContext;

  if (finalizer->finalize_cb) {
    js__finalize(finalizer->env, finalizer->finalize_cb, finalizer->data, finalizer->finalize_hint);
  }

  free(finalizer);
}

int
js_create_external_arraybuffer(js_env_t *env, void *data, size_t len, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result) {
  if (env->exception) return js__error(env);

  js_finalizer_t *finalizer = malloc(sizeof(js_finalizer_t));

  finalizer->env = env;
  finalizer->data = data;
  finalizer->finalize_cb = finalize_cb;
  finalizer->finalize_hint = finalize_hint;

  JSObjectRef arraybuffer = JSObjectMakeArrayBufferWithBytesNoCopy(env->context, data, len, js__on_external_arraybuffer_finalize, (void *) finalizer, &env->exception);

  if (env->exception) return js__propagate_exception(env);

  *result = (js_value_t *) arraybuffer;

  js__attach_to_handle_scope(env, env->scope, arraybuffer);

  return 0;
}

// https://bugs.webkit.org/show_bug.cgi?id=250552
int
js_detach_arraybuffer(js_env_t *env, js_value_t *arraybuffer) {
  return 0;
}

int
js_get_arraybuffer_backing_store(js_env_t *env, js_value_t *arraybuffer, js_arraybuffer_backing_store_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  js_arraybuffer_backing_store_t *backing_store = malloc(sizeof(js_arraybuffer_backing_store_t));

  backing_store->env = env;
  atomic_init(&backing_store->references, 1);

  backing_store->data = JSObjectGetArrayBufferBytesPtr(env->context, (JSObjectRef) arraybuffer, &exception);

  if (exception == NULL) backing_store->len = JSObjectGetArrayBufferByteLength(env->context, (JSObjectRef) arraybuffer, &exception);

  if (exception) {
    free(backing_store);

    return js__propagate_exception_unless_pending(env, exception);
  }

  backing_store->owner = (JSValueRef) arraybuffer;

  JSValueProtect(env->context, backing_store->owner);

  intrusive_list_prepend(&env->backing_stores, &backing_store->list);

  *result = backing_store;

  return 0;
}

// https://bugs.webkit.org/show_bug.cgi?id=257709
int
js_create_sharedarraybuffer(js_env_t *env, size_t len, void **data, js_value_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

// https://bugs.webkit.org/show_bug.cgi?id=257709
int
js_create_sharedarraybuffer_with_backing_store(js_env_t *env, js_arraybuffer_backing_store_t *backing_store, void **data, size_t *len, js_value_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

// https://bugs.webkit.org/show_bug.cgi?id=257709
int
js_create_unsafe_sharedarraybuffer(js_env_t *env, size_t len, void **data, js_value_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

// https://bugs.webkit.org/show_bug.cgi?id=257709
int
js_create_external_sharedarraybuffer(js_env_t *env, void *data, size_t len, js_finalize_cb finalize_cb, void *finalize_hint, js_value_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

// https://bugs.webkit.org/show_bug.cgi?id=257709
int
js_get_sharedarraybuffer_backing_store(js_env_t *env, js_value_t *sharedarraybuffer, js_arraybuffer_backing_store_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_release_arraybuffer_backing_store(js_env_t *env, js_arraybuffer_backing_store_t *backing_store) {
  // Allow continuing even with a pending exception

  js__release_backing_store(backing_store);

  return 0;
}

static inline JSTypedArrayType
js__convert_from_typedarray_type(js_typedarray_type_t type) {
  switch (type) {
  case js_int8array:
    return kJSTypedArrayTypeInt8Array;
  case js_uint8array:
  default:
    return kJSTypedArrayTypeUint8Array;
  case js_uint8clampedarray:
    return kJSTypedArrayTypeUint8ClampedArray;
  case js_int16array:
    return kJSTypedArrayTypeInt16Array;
  case js_uint16array:
    return kJSTypedArrayTypeUint16Array;
  case js_int32array:
    return kJSTypedArrayTypeInt32Array;
  case js_uint32array:
    return kJSTypedArrayTypeUint32Array;
  case js_float32array:
    return kJSTypedArrayTypeFloat32Array;
  case js_float64array:
    return kJSTypedArrayTypeFloat64Array;
  case js_bigint64array:
    return kJSTypedArrayTypeBigInt64Array;
  case js_biguint64array:
    return kJSTypedArrayTypeBigUint64Array;
  }
}

static inline js_typedarray_type_t
js__convert_to_typedarray_type(JSTypedArrayType type) {
  switch (type) {
  case kJSTypedArrayTypeInt8Array:
    return js_int8array;
  case kJSTypedArrayTypeInt16Array:
    return js_int16array;
    break;
  case kJSTypedArrayTypeInt32Array:
    return js_int32array;
  case kJSTypedArrayTypeUint8Array:
    return js_uint8array;
  case kJSTypedArrayTypeUint8ClampedArray:
    return js_uint8clampedarray;
  case kJSTypedArrayTypeUint16Array:
    return js_uint16array;
  case kJSTypedArrayTypeUint32Array:
    return js_uint32array;
  case kJSTypedArrayTypeFloat32Array:
    return js_float32array;
  case kJSTypedArrayTypeFloat64Array:
    return js_float64array;
  case kJSTypedArrayTypeBigInt64Array:
    return js_bigint64array;
  case kJSTypedArrayTypeBigUint64Array:
    return js_biguint64array;

  case kJSTypedArrayTypeArrayBuffer:
  case kJSTypedArrayTypeNone:
    return -1;
  }
}

int
js_create_typedarray(js_env_t *env, js_typedarray_type_t type, size_t len, js_value_t *arraybuffer, size_t offset, js_value_t **result) {
  if (env->exception) return js__error(env);

  JSObjectRef typedarray = JSObjectMakeTypedArrayWithArrayBufferAndOffset(
    env->context,
    js__convert_from_typedarray_type(type),
    (JSObjectRef) arraybuffer,
    offset,
    len,
    &env->exception
  );

  if (env->exception) return js__propagate_exception(env);

  *result = (js_value_t *) typedarray;

  js__attach_to_handle_scope(env, env->scope, typedarray);

  return 0;
}

int
js_create_dataview(js_env_t *env, size_t len, js_value_t *arraybuffer, size_t offset, js_value_t **result) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString("DataView");

  JSValueRef constructor = JSObjectGetProperty(env->context, JSContextGetGlobalObject(env->context), ref, &env->exception);

  JSStringRelease(ref);

  if (env->exception) return js__propagate_exception(env);

  JSValueRef argv[] = {(JSValueRef) arraybuffer, JSValueMakeNumber(env->context, offset), JSValueMakeNumber(env->context, len)};

  JSObjectRef dataview = JSObjectCallAsConstructor(env->context, (JSObjectRef) constructor, 3, argv, &env->exception);

  if (env->exception) return js__propagate_exception(env);

  *result = (js_value_t *) dataview;

  js__attach_to_handle_scope(env, env->scope, dataview);

  return 0;
}

int
js_coerce_to_boolean(js_env_t *env, js_value_t *value, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef boolean = JSValueMakeBoolean(env->context, JSValueToBoolean(env->context, (JSValueRef) value));

  *result = (js_value_t *) boolean;

  js__attach_to_handle_scope(env, env->scope, boolean);

  return 0;
}

int
js_coerce_to_number(js_env_t *env, js_value_t *value, js_value_t **result) {
  if (env->exception) return js__error(env);

  env->depth++;

  JSValueRef number = JSValueMakeNumber(env->context, JSValueToNumber(env->context, (JSValueRef) value, &env->exception));

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  *result = (js_value_t *) number;

  js__attach_to_handle_scope(env, env->scope, number);

  return 0;
}

int
js_coerce_to_string(js_env_t *env, js_value_t *value, js_value_t **result) {
  if (env->exception) return js__error(env);

  env->depth++;

  JSStringRef ref = JSValueToStringCopy(env->context, (JSValueRef) value, &env->exception);

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  JSValueRef string = JSValueMakeString(env->context, ref);

  JSStringRelease(ref);

  *result = (js_value_t *) string;

  js__attach_to_handle_scope(env, env->scope, string);

  return 0;
}

int
js_coerce_to_object(js_env_t *env, js_value_t *value, js_value_t **result) {
  if (env->exception) return js__error(env);

  JSObjectRef object = JSValueToObject(env->context, (JSValueRef) value, &env->exception);

  if (env->exception) return js__propagate_exception(env);

  *result = (js_value_t *) object;

  js__attach_to_handle_scope(env, env->scope, object);

  return 0;
}

// https://bugs.webkit.org/show_bug.cgi?id=250511
int
js_typeof(js_env_t *env, js_value_t *value, js_value_type_t *result) {
  // Allow continuing even with a pending exception

  JSType type = JSValueGetType(env->context, (JSValueRef) value);

  switch (type) {
  case kJSTypeUndefined:
    *result = js_undefined;
    break;
  case kJSTypeNull:
    *result = js_null;
    break;
  case kJSTypeBoolean:
    *result = js_boolean;
    break;
  case kJSTypeNumber:
    *result = js_number;
    break;
  case kJSTypeString:
    *result = js_string;
    break;
  case kJSTypeObject:
    *result = JSObjectIsFunction(env->context, (JSObjectRef) value)
                ? js_function
              : JSValueIsObjectOfClass(env->context, (JSValueRef) value, env->classes.external)
                ? js_external
                : js_object;
    break;
  case kJSTypeSymbol:
    *result = js_symbol;
    break;
  case kJSTypeBigInt:
    *result = js_bigint;
    break;
  }

  return 0;
}

int
js_instanceof(js_env_t *env, js_value_t *object, js_value_t *constructor, bool *result) {
  if (env->exception) return js__error(env);

  env->depth++;

  *result = JSValueIsInstanceOfConstructor(env->context, (JSValueRef) object, (JSObjectRef) constructor, &env->exception);

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  return 0;
}

int
js_is_undefined(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueIsUndefined(env->context, (JSValueRef) value);

  return 0;
}

int
js_is_null(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueIsNull(env->context, (JSValueRef) value);

  return 0;
}

int
js_is_boolean(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueIsBoolean(env->context, (JSValueRef) value);

  return 0;
}

int
js_is_boolean_object(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "Boolean", result);
}

int
js_is_number(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueIsNumber(env->context, (JSValueRef) value);

  return 0;
}

int
js_is_number_object(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "Number", result);
}

int
js_is_int32(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  if (JSValueIsNumber(env->context, (JSValueRef) value)) {
    JSValueRef exception = NULL;

    double number = JSValueToNumber(env->context, (JSValueRef) value, &exception);

    if (exception) return js__propagate_exception_unless_pending(env, exception);

    double integral;

    *result = modf(number, &integral) == 0.0 && integral >= INT32_MIN && integral <= INT32_MAX;
  } else {
    *result = false;
  }

  return 0;
}

int
js_is_uint32(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  if (JSValueIsNumber(env->context, (JSValueRef) value)) {
    JSValueRef exception = NULL;

    double number = JSValueToNumber(env->context, (JSValueRef) value, &exception);

    if (exception) return js__propagate_exception_unless_pending(env, exception);

    double integral;

    *result = modf(number, &integral) == 0.0 && integral >= 0.0 && integral <= UINT32_MAX;
  } else {
    *result = false;
  }

  return 0;
}

int
js_is_string(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueIsString(env->context, (JSValueRef) value);

  return 0;
}

int
js_is_string_object(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "String", result);
}

int
js_is_symbol(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueIsSymbol(env->context, (JSValueRef) value);

  return 0;
}

int
js_is_symbol_object(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "Symbol", result);
}

int
js_is_object(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueIsObject(env->context, (JSValueRef) value);

  return 0;
}

int
js_is_function(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueIsObject(env->context, (JSValueRef) value) && JSObjectIsFunction(env->context, (JSObjectRef) value);

  return 0;
}

int
js_is_async_function(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = false;

  return 0;
}

int
js_is_generator_function(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = false;

  return 0;
}

int
js_is_generator(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = false;

  return 0;
}

int
js_is_arguments(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = false;

  return 0;
}

int
js_is_array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueIsArray(env->context, (JSValueRef) value);

  return 0;
}

int
js_is_external(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueIsObjectOfClass(env->context, (JSValueRef) value, env->classes.external);

  return 0;
}

int
js_is_wrapped(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  if (!JSValueIsObject(env->context, (JSValueRef) value)) {
    *result = false;

    return 0;
  }

  JSValueRef exception = NULL;

  JSStringRef ref = JSStringCreateWithUTF8CString("__native_external");

  env->depth++;

  JSValueRef external = JSObjectGetProperty(env->context, (JSObjectRef) value, ref, &exception);

  env->depth--;

  bool wrapped = exception == NULL &&
                 JSValueIsObjectOfClass(env->context, external, env->classes.wrap) &&
                 js__is_own_property(env, (JSObjectRef) value, ref, external, &exception) &&
                 JSObjectGetPrivate((JSObjectRef) external) != NULL;

  JSStringRelease(ref);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = wrapped;

  return 0;
}

int
js_is_delegate(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueIsObjectOfClass(env->context, (JSValueRef) value, env->classes.delegate);

  return 0;
}

int
js_is_bigint(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  if (__builtin_available(macOS 15.0, iOS 18.0, *)) {
    *result = JSValueIsBigInt(env->context, (JSValueRef) value);
  } else {
    *result = false;
  }

  return 0;
}

int
js_is_bigint_object(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "BigInt", result);
}

int
js_is_date(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueIsDate(env->context, (JSValueRef) value);

  return 0;
}

int
js_is_regexp(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "RegExp", result);
}

int
js_is_error(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "Error", result);
}

int
js_is_promise(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "Promise", result);
}

int
js_is_proxy(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = false;

  return 0;
}

int
js_is_map(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "Map", result);
}

int
js_is_map_iterator(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = false;

  return 0;
}

int
js_is_set(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "Set", result);
}

int
js_is_set_iterator(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = false;

  return 0;
}

int
js_is_weak_map(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "WeakMap", result);
}

int
js_is_weak_set(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "WeakSet", result);
}

int
js_is_weak_ref(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "WeakRef", result);
}

int
js_is_arraybuffer(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = type == kJSTypedArrayTypeArrayBuffer;

  return 0;
}

// https://bugs.webkit.org/show_bug.cgi?id=250552
int
js_is_detached_arraybuffer(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = false;

  return 0;
}

// https://bugs.webkit.org/show_bug.cgi?id=250552
int
js_is_detachable_arraybuffer(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = false;

  return 0;
}

int
js_is_sharedarraybuffer(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSStringRef ref = JSStringCreateWithUTF8CString("SharedArrayBuffer");

  env->depth++;

  JSValueRef constructor = JSObjectGetProperty(env->context, JSContextGetGlobalObject(env->context), ref, &exception);

  env->depth--;

  JSStringRelease(ref);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  if (JSValueIsUndefined(env->context, constructor)) {
    *result = false;

    return 0;
  }

  return js__is_instance_of_global(env, value, "SharedArrayBuffer", result);
}

int
js_is_typedarray(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = type != kJSTypedArrayTypeNone && type != kJSTypedArrayTypeArrayBuffer;

  return 0;
}

int
js_is_int8array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = type == kJSTypedArrayTypeInt8Array;

  return 0;
}

int
js_is_uint8array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = type == kJSTypedArrayTypeUint8Array;

  return 0;
}

int
js_is_uint8clampedarray(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = type == kJSTypedArrayTypeUint8ClampedArray;

  return 0;
}

int
js_is_int16array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = type == kJSTypedArrayTypeInt16Array;

  return 0;
}

int
js_is_uint16array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = type == kJSTypedArrayTypeUint16Array;

  return 0;
}

int
js_is_int32array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = type == kJSTypedArrayTypeInt32Array;

  return 0;
}

int
js_is_uint32array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = type == kJSTypedArrayTypeUint32Array;

  return 0;
}

int
js_is_float16array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = false;

  return 0;
}

int
js_is_float32array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = type == kJSTypedArrayTypeFloat32Array;

  return 0;
}

int
js_is_float64array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = type == kJSTypedArrayTypeFloat64Array;

  return 0;
}

int
js_is_bigint64array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = type == kJSTypedArrayTypeBigInt64Array;

  return 0;
}

int
js_is_biguint64array(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = type == kJSTypedArrayTypeBigUint64Array;

  return 0;
}

int
js_is_dataview(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  return js__is_instance_of_global(env, value, "DataView", result);
}

int
js_is_module_namespace(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = false;

  return 0;
}

int
js_get_object_type(js_env_t *env, js_value_t *value, js_object_type_t *result) {
  // Allow continuing even with a pending exception

  int err;

  bool is;

  // Classify by way of the individual predicates, in the order of precedence
  // documented for `js_object_type_t`, so that the two cannot drift apart. The
  // saving is in classifying with a single call, not in the predicates
  // themselves, which are all cheap.
#define V(type, predicate) \
  err = predicate(env, value, &is); \
  assert(err == 0); \
  if (is) { \
    *result = type; \
    return 0; \
  }

  V(js_array, js_is_array)
  V(js_arguments, js_is_arguments)
  V(js_date, js_is_date)
  V(js_regexp, js_is_regexp)
  V(js_error, js_is_error)
  V(js_promise, js_is_promise)
  V(js_proxy, js_is_proxy)
  V(js_generator, js_is_generator)
  V(js_map, js_is_map)
  V(js_set, js_is_set)
  V(js_map_iterator, js_is_map_iterator)
  V(js_set_iterator, js_is_set_iterator)
  V(js_weak_map, js_is_weak_map)
  V(js_weak_set, js_is_weak_set)
  V(js_weak_ref, js_is_weak_ref)
  V(js_arraybuffer, js_is_arraybuffer)
  V(js_sharedarraybuffer, js_is_sharedarraybuffer)
  V(js_typedarray, js_is_typedarray)
  V(js_dataview, js_is_dataview)
  V(js_module_namespace, js_is_module_namespace)
  V(js_boolean_object, js_is_boolean_object)
  V(js_number_object, js_is_number_object)
  V(js_string_object, js_is_string_object)
  V(js_symbol_object, js_is_symbol_object)
  V(js_bigint_object, js_is_bigint_object)
  V((js_object_type_t) js_external, js_is_external)
#undef V

  *result = (js_object_type_t) js_object;

  return 0;
}

int
js_strict_equals(js_env_t *env, js_value_t *a, js_value_t *b, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueIsStrictEqual(env->context, (JSValueRef) a, (JSValueRef) b);

  return 0;
}

int
js_get_continuation_snapshot(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  *result = (js_value_t *) env->continuation_snapshot;

  js__attach_to_handle_scope(env, env->scope, env->continuation_snapshot);

  return 0;
}

int
js_open_continuation_scope(js_env_t *env, js_value_t *snapshot, js_continuation_scope_t **result) {
  // Allow continuing even with a pending exception

  if (snapshot == NULL) snapshot = (js_value_t *) JSValueMakeUndefined(env->context);

  js__open_continuation_scope(env, (JSValueRef) snapshot, result);

  return 0;
}

int
js_close_continuation_scope(js_env_t *env, js_continuation_scope_t *scope) {
  // Allow continuing even with a pending exception

  js__close_continuation_scope(env, scope);

  return 0;
}

static inline JSValueRef
js__get_continuation_snapshot_entry(js_env_t *env, uint32_t index, JSValueRef *exception) {
  if (JSValueIsUndefined(env->context, env->continuation_snapshot)) {
    return JSValueMakeUndefined(env->context);
  }

  return JSObjectGetPropertyAtIndex(env->context, (JSObjectRef) env->continuation_snapshot, index, exception);
}

int
js_get_continuation_variable(js_env_t *env, js_value_t *symbol, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSValueRef value = NULL;

  for (uint32_t i = 0; value == NULL && exception == NULL; i += 2) {
    JSValueRef key = js__get_continuation_snapshot_entry(env, i, &exception);

    if (exception) break;

    if (key == (JSValueRef) symbol) value = js__get_continuation_snapshot_entry(env, i + 1, &exception);
    else if (JSValueIsUndefined(env->context, key)) value = key;
  }

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = (js_value_t *) value;

  js__attach_to_handle_scope(env, env->scope, value);

  return 0;
}

int
js_open_continuation_variable_scope(js_env_t *env, js_value_t *symbol, js_value_t *value, js_continuation_scope_t **result) {
  // Allow continuing even with a pending exception

  size_t len = 0, capacity = 8;

  JSValueRef *entries = malloc(capacity * sizeof(JSValueRef));

  JSValueRef exception = NULL;

  for (uint32_t i = 0;; i += 2) {
    JSValueRef key = js__get_continuation_snapshot_entry(env, i, &exception);

    if (exception || JSValueIsUndefined(env->context, key)) break;

    if (key == (JSValueRef) symbol) continue;

    if (len + 5 > capacity) {
      capacity *= 2;

      entries = realloc(entries, capacity * sizeof(JSValueRef));
    }

    entries[len++] = key;
    entries[len++] = js__get_continuation_snapshot_entry(env, i + 1, &exception);

    if (exception) break;
  }

  if (exception) {
    free(entries);

    return js__propagate_exception_unless_pending(env, exception);
  }

  if (!JSValueIsUndefined(env->context, (JSValueRef) value)) {
    entries[len++] = (JSValueRef) symbol;
    entries[len++] = (JSValueRef) value;
  }

  JSValueRef snapshot;

  if (len) {
    // End the snapshot with an undefined element so that walking it never
    // reads past its end, where a getter on the prototype could run.
    entries[len++] = JSValueMakeUndefined(env->context);

    snapshot = JSObjectMakeArray(env->context, len, entries, &exception);

    if (exception) {
      free(entries);

      return js__propagate_exception_unless_pending(env, exception);
    }

    js__attach_to_handle_scope(env, env->scope, snapshot);
  } else {
    snapshot = JSValueMakeUndefined(env->context);
  }

  free(entries);

  js__open_continuation_scope(env, snapshot, result);

  return 0;
}

int
js_get_global(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSObjectRef global = JSContextGetGlobalObject(env->context);

  *result = (js_value_t *) global;

  js__attach_to_handle_scope(env, env->scope, global);

  return 0;
}

int
js_get_object_global(js_env_t *env, js_value_t *object, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSGlobalContextRef context = JSObjectGetGlobalContext((JSObjectRef) object);

  JSValueRef value;

  if (context) {
    value = JSContextGetGlobalObject(context);
  } else {
    value = JSValueMakeNull(env->context);
  }

  *result = (js_value_t *) value;

  js__attach_to_handle_scope(env, env->scope, value);

  return 0;
}

int
js_get_undefined(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef undefined = JSValueMakeUndefined(env->context);

  *result = (js_value_t *) undefined;

  js__attach_to_handle_scope(env, env->scope, undefined);

  return 0;
}

int
js_get_null(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef null = JSValueMakeNull(env->context);

  *result = (js_value_t *) null;

  js__attach_to_handle_scope(env, env->scope, null);

  return 0;
}

int
js_get_boolean(js_env_t *env, bool value, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef boolean = JSValueMakeBoolean(env->context, value);

  *result = (js_value_t *) boolean;

  js__attach_to_handle_scope(env, env->scope, boolean);

  return 0;
}

int
js_get_value_bool(js_env_t *env, js_value_t *value, bool *result) {
  // Allow continuing even with a pending exception

  *result = JSValueToBoolean(env->context, (JSValueRef) value);

  return 0;
}

int
js_get_value_int32(js_env_t *env, js_value_t *value, int32_t *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  if (__builtin_available(macOS 15.0, iOS 18.0, *)) {
    int32_t number = JSValueToInt32(env->context, (JSValueRef) value, &exception);

    if (exception) return js__propagate_exception_unless_pending(env, exception);

    *result = number;
  } else {
    double number = JSValueToNumber(env->context, (JSValueRef) value, &exception);

    if (exception) return js__propagate_exception_unless_pending(env, exception);

    *result = (int32_t) number;
  }

  return 0;
}

int
js_get_value_uint32(js_env_t *env, js_value_t *value, uint32_t *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  if (__builtin_available(macOS 15.0, iOS 18.0, *)) {
    uint32_t number = JSValueToUInt32(env->context, (JSValueRef) value, &exception);

    if (exception) return js__propagate_exception_unless_pending(env, exception);

    *result = number;
  } else {
    double number = JSValueToNumber(env->context, (JSValueRef) value, &exception);

    if (exception) return js__propagate_exception_unless_pending(env, exception);

    *result = (uint32_t) number;
  }

  return 0;
}

int
js_get_value_int64(js_env_t *env, js_value_t *value, int64_t *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  double number = JSValueToNumber(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  if (!isfinite(number)) *result = 0;
  else if (number <= (double) INT64_MIN) *result = INT64_MIN;
  else if (number >= (double) INT64_MAX) *result = INT64_MAX;
  else *result = (int64_t) number;

  return 0;
}

int
js_get_value_double(js_env_t *env, js_value_t *value, double *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  double number = JSValueToNumber(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = number;

  return 0;
}

int
js_get_value_bigint_int64(js_env_t *env, js_value_t *value, int64_t *result, bool *lossless) {
  if (__builtin_available(macOS 15.0, iOS 18.0, *)) {
    JSValueRef exception = NULL;

    int64_t number = JSValueToInt64(env->context, (JSValueRef) value, &exception);

    if (exception) return js__propagate_exception_unless_pending(env, exception);

    *result = number;

    // The conversion truncates the BigInt to 64 bits, so it is lossless only
    // when reconstructing a BigInt from the truncated result yields a value
    // that is strictly equal to the original.
    if (lossless != NULL) {
      JSValueRef roundtrip = JSBigIntCreateWithInt64(env->context, number, &exception);

      if (exception) return js__propagate_exception_unless_pending(env, exception);

      *lossless = JSValueIsStrictEqual(env->context, (JSValueRef) value, roundtrip);
    }

    return 0;
  } else {
    js_throw_error(env, NULL, "Unsupported operation");

    return js__error(env);
  }
}

int
js_get_value_bigint_uint64(js_env_t *env, js_value_t *value, uint64_t *result, bool *lossless) {
  if (__builtin_available(macOS 15.0, iOS 18.0, *)) {
    JSValueRef exception = NULL;

    uint64_t number = JSValueToUInt64(env->context, (JSValueRef) value, &exception);

    if (exception) return js__propagate_exception_unless_pending(env, exception);

    *result = number;

    // The conversion truncates the BigInt to 64 bits, so it is lossless only
    // when reconstructing a BigInt from the truncated result yields a value
    // that is strictly equal to the original.
    if (lossless != NULL) {
      JSValueRef roundtrip = JSBigIntCreateWithUInt64(env->context, number, &exception);

      if (exception) return js__propagate_exception_unless_pending(env, exception);

      *lossless = JSValueIsStrictEqual(env->context, (JSValueRef) value, roundtrip);
    }

    return 0;
  } else {
    js_throw_error(env, NULL, "Unsupported operation");

    return js__error(env);
  }
}

int
js_get_value_bigint_words(js_env_t *env, js_value_t *value, int *sign, uint64_t *words, size_t len, size_t *result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

static size_t
js__utf16le_prefix(size_t (*length)(const utf16_t *, size_t), const utf16_t *utf16, size_t utf16_len, size_t len) {
  size_t lo = 0, hi = utf16_len;

  while (lo < hi) {
    size_t mid = lo + (hi - lo + 1) / 2;

    if (length(utf16, mid) <= len) lo = mid;
    else hi = mid - 1;
  }

  return lo;
}

int
js_get_value_string_utf8(js_env_t *env, js_value_t *value, utf8_t *str, size_t len, size_t *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSStringRef ref = JSValueToStringCopy(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  size_t utf16_len = JSStringGetLength(ref);

  const JSChar *utf16 = JSStringGetCharactersPtr(ref);

  if (str == NULL) {
    *result = utf8_length_from_utf16le(utf16, utf16_len);
  } else if (len != 0) {
    size_t prefix = utf16_len;

    if (utf8_length_from_utf16le(utf16, utf16_len) > len) {
      prefix = js__utf16le_prefix(utf8_length_from_utf16le, utf16, utf16_len, len);
    }

    size_t written = utf16le_convert_to_utf8(utf16, prefix, str);

    if (written < len) str[written] = '\0';

    if (result) *result = written;
  } else if (result) *result = 0;

  JSStringRelease(ref);

  return 0;
}

int
js_get_value_string_utf16le(js_env_t *env, js_value_t *value, utf16_t *str, size_t len, size_t *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSStringRef ref = JSValueToStringCopy(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  size_t utf16_len = JSStringGetLength(ref);

  const JSChar *utf16 = JSStringGetCharactersPtr(ref);

  if (str == NULL) {
    *result = utf16_len;
  } else if (len != 0) {
    size_t written = len < utf16_len ? len : utf16_len;

    memcpy(str, utf16, written * sizeof(utf16_t));

    if (written < len) str[written] = L'\0';

    if (result) *result = written;
  } else if (result) *result = 0;

  JSStringRelease(ref);

  return 0;
}

int
js_get_value_string_latin1(js_env_t *env, js_value_t *value, latin1_t *str, size_t len, size_t *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  JSStringRef ref = JSValueToStringCopy(env->context, (JSValueRef) value, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  size_t utf16_len = JSStringGetLength(ref);

  const JSChar *utf16 = JSStringGetCharactersPtr(ref);

  if (str == NULL) {
    *result = latin1_length_from_utf16le(utf16, utf16_len);
  } else if (len != 0) {
    size_t prefix = utf16_len;

    if (latin1_length_from_utf16le(utf16, utf16_len) > len) {
      prefix = js__utf16le_prefix(latin1_length_from_utf16le, utf16, utf16_len, len);
    }

    size_t written = utf16le_convert_to_latin1(utf16, prefix, str);

    if (written < len) str[written] = '\0';

    if (result) *result = written;
  } else if (result) *result = 0;

  JSStringRelease(ref);

  return 0;
}

int
js_get_value_external(js_env_t *env, js_value_t *value, void **result) {
  // Allow continuing even with a pending exception

  js_finalizer_t *finalizer = (js_finalizer_t *) JSObjectGetPrivate((JSObjectRef) value);

  *result = finalizer->data;

  return 0;
}

int
js_get_value_date(js_env_t *env, js_value_t *value, double *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  env->depth++;

  double time = JSValueToNumber(env->context, (JSValueRef) value, &exception);

  env->depth--;

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = time;

  return 0;
}

int
js_get_array_length(js_env_t *env, js_value_t *array, uint32_t *result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  env->depth++;

  double length = js__get_number(env, (JSObjectRef) array, "length", &exception);

  env->depth--;

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  *result = (uint32_t) length;

  return 0;
}

int
js_get_array_elements(js_env_t *env, js_value_t *array, js_value_t **elements, size_t len, size_t offset, uint32_t *result) {
  if (env->exception) return js__error(env);

  int err;

  uint32_t written = 0;

  env->depth++;

  uint32_t m;
  err = js_get_array_length(env, array, &m);

  if (err < 0) {
    env->depth--;

    return err;
  }

  for (uint32_t i = 0, n = len, j = offset; i < n && j < m; i++, j++) {
    JSValueRef value = JSObjectGetPropertyAtIndex(env->context, (JSObjectRef) array, j, &env->exception);

    if (env->exception) {
      env->depth--;

      return js__propagate_call_exception(env, env->exception);
    }

    elements[i] = (js_value_t *) value;

    js__attach_to_handle_scope(env, env->scope, value);

    written++;
  }

  env->depth--;

  js__clear_termination_exception(env);

  if (result) *result = written;

  return 0;
}

int
js_set_array_elements(js_env_t *env, js_value_t *array, js_value_t *const elements[], size_t len, size_t offset) {
  if (env->exception) return js__error(env);

  env->depth++;

  for (uint32_t i = 0, n = len, j = offset; i < n; i++, j++) {
    JSObjectSetPropertyAtIndex(env->context, (JSObjectRef) array, j, (JSValueRef) elements[i], &env->exception);

    if (env->exception) {
      env->depth--;

      return js__propagate_call_exception(env, env->exception);
    }
  }

  env->depth--;

  js__clear_termination_exception(env);

  return 0;
}

int
js_get_prototype(js_env_t *env, js_value_t *object, js_value_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef prototype = JSObjectGetPrototype(env->context, (JSObjectRef) object);

  *result = (js_value_t *) prototype;

  js__attach_to_handle_scope(env, env->scope, prototype);

  return 0;
}

int
js_set_prototype(js_env_t *env, js_value_t *object, js_value_t *prototype) {
  if (env->exception) return js__error(env);

  JSObjectSetPrototype(env->context, (JSObjectRef) object, (JSValueRef) prototype);

  return 0;
}

static int
js__set_integrity_level(js_env_t *env, js_value_t *object, const char *method) {
  JSObjectRef global = JSContextGetGlobalObject(env->context);

  JSStringRef object_ref = JSStringCreateWithUTF8CString("Object");

  JSValueRef constructor = JSObjectGetProperty(env->context, global, object_ref, &env->exception);

  JSStringRelease(object_ref);

  if (env->exception) return js__propagate_exception(env);

  JSStringRef method_ref = JSStringCreateWithUTF8CString(method);

  JSValueRef fn = JSObjectGetProperty(env->context, (JSObjectRef) constructor, method_ref, &env->exception);

  JSStringRelease(method_ref);

  if (env->exception) return js__propagate_exception(env);

  JSValueRef argv[] = {(JSValueRef) object};

  env->depth++;

  JSObjectCallAsFunction(env->context, (JSObjectRef) fn, (JSObjectRef) constructor, 1, argv, &env->exception);

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  return 0;
}

int
js_seal(js_env_t *env, js_value_t *object) {
  if (env->exception) return js__error(env);

  return js__set_integrity_level(env, object, "seal");
}

int
js_freeze(js_env_t *env, js_value_t *object) {
  if (env->exception) return js__error(env);

  return js__set_integrity_level(env, object, "freeze");
}

int
js_get_property_names(js_env_t *env, js_value_t *object, js_value_t **result) {
  if (env->exception) return js__error(env);

  env->depth++;

  JSPropertyNameArrayRef properties = JSObjectCopyPropertyNames(env->context, (JSObjectRef) object);

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  size_t len = JSPropertyNameArrayGetCount(properties);

  JSValueRef argv[] = {JSValueMakeNumber(env->context, (double) len)};

  JSObjectRef array = JSObjectMakeArray(env->context, 1, argv, &env->exception);

  if (env->exception) goto err;

  for (size_t i = 0; i < len; i++) {
    JSStringRef name = JSPropertyNameArrayGetNameAtIndex(properties, i);

    JSObjectSetPropertyAtIndex(env->context, array, i, JSValueMakeString(env->context, name), &env->exception);

    if (env->exception) goto err;
  }

  JSPropertyNameArrayRelease(properties);

  if (result) {
    *result = (js_value_t *) array;

    js__attach_to_handle_scope(env, env->scope, array);
  }

  return 0;

err:
  JSPropertyNameArrayRelease(properties);

  return js__propagate_exception(env);
}

int
js_get_filtered_property_names(js_env_t *env, js_value_t *object, js_key_collection_mode_t mode, js_property_filter_t property_filter, js_index_filter_t index_filter, js_key_conversion_mode_t key_conversion, js_value_t **result) {
  if (env->exception) return js__error(env);

  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_get_property(js_env_t *env, js_value_t *object, js_value_t *key, js_value_t **result) {
  if (env->exception) return js__error(env);

  env->depth++;

  JSValueRef value = JSObjectGetPropertyForKey(env->context, (JSObjectRef) object, (JSValueRef) key, &env->exception);

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  if (result) {
    *result = (js_value_t *) value;

    js__attach_to_handle_scope(env, env->scope, value);
  }

  return 0;
}

int
js_has_property(js_env_t *env, js_value_t *object, js_value_t *key, bool *result) {
  if (env->exception) return js__error(env);

  env->depth++;

  bool value = JSObjectHasPropertyForKey(env->context, (JSObjectRef) object, (JSValueRef) key, &env->exception);

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  if (result) *result = value;

  return 0;
}

int
js_has_own_property(js_env_t *env, js_value_t *object, js_value_t *key, bool *result) {
  if (env->exception) return js__error(env);

  env->depth++;

  bool value = JSObjectHasPropertyForKey(env->context, (JSObjectRef) object, (JSValueRef) key, &env->exception);

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  if (result) *result = value;

  return 0;
}

int
js_set_property(js_env_t *env, js_value_t *object, js_value_t *key, js_value_t *value) {
  if (env->exception) return js__error(env);

  env->depth++;

  JSObjectSetPropertyForKey(env->context, (JSObjectRef) object, (JSValueRef) key, (JSValueRef) value, kJSPropertyAttributeNone, &env->exception);

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  return 0;
}

int
js_delete_property(js_env_t *env, js_value_t *object, js_value_t *key, bool *result) {
  if (env->exception) return js__error(env);

  env->depth++;

  bool value = JSObjectDeletePropertyForKey(env->context, (JSObjectRef) object, (JSValueRef) key, &env->exception);

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  if (result) *result = value;

  return 0;
}

int
js_get_named_property(js_env_t *env, js_value_t *object, const char *name, js_value_t **result) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString(name);

  env->depth++;

  JSValueRef value = JSObjectGetProperty(env->context, (JSObjectRef) object, ref, &env->exception);

  env->depth--;

  JSStringRelease(ref);

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  if (result) {
    *result = (js_value_t *) value;

    js__attach_to_handle_scope(env, env->scope, value);
  }

  return 0;
}

int
js_has_named_property(js_env_t *env, js_value_t *object, const char *name, bool *result) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString(name);

  env->depth++;

  bool value = JSObjectHasPropertyForKey(env->context, (JSObjectRef) object, JSValueMakeString(env->context, ref), &env->exception);

  env->depth--;

  JSStringRelease(ref);

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  if (result) *result = value;

  return 0;
}

int
js_set_named_property(js_env_t *env, js_value_t *object, const char *name, js_value_t *value) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString(name);

  env->depth++;

  JSObjectSetProperty(env->context, (JSObjectRef) object, ref, (JSValueRef) value, kJSPropertyAttributeNone, &env->exception);

  env->depth--;

  JSStringRelease(ref);

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  return 0;
}

int
js_delete_named_property(js_env_t *env, js_value_t *object, const char *name, bool *result) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString(name);

  env->depth++;

  bool value = JSObjectDeleteProperty(env->context, (JSObjectRef) object, ref, &env->exception);

  env->depth--;

  JSStringRelease(ref);

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  if (result) *result = value;

  return 0;
}

int
js_get_element(js_env_t *env, js_value_t *object, uint32_t index, js_value_t **result) {
  if (env->exception) return js__error(env);

  env->depth++;

  JSValueRef value = JSObjectGetPropertyAtIndex(env->context, (JSObjectRef) object, index, &env->exception);

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  if (result) {
    *result = (js_value_t *) value;

    js__attach_to_handle_scope(env, env->scope, value);
  }

  return 0;
}

int
js_has_element(js_env_t *env, js_value_t *object, uint32_t index, bool *result) {
  if (env->exception) return js__error(env);

  JSValueRef key = JSValueMakeNumber(env->context, (double) index);

  env->depth++;

  bool value = JSObjectHasPropertyForKey(env->context, (JSObjectRef) object, key, &env->exception);

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  if (result) *result = value;

  return 0;
}

int
js_set_element(js_env_t *env, js_value_t *object, uint32_t index, js_value_t *value) {
  if (env->exception) return js__error(env);

  env->depth++;

  JSObjectSetPropertyAtIndex(env->context, (JSObjectRef) object, index, (JSValueRef) value, &env->exception);

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  return 0;
}

int
js_delete_element(js_env_t *env, js_value_t *object, uint32_t index, bool *result) {
  if (env->exception) return js__error(env);

  JSValueRef key = JSValueMakeNumber(env->context, (double) index);

  env->depth++;

  bool value = JSObjectDeletePropertyForKey(env->context, (JSObjectRef) object, key, &env->exception);

  env->depth--;

  if (env->exception) return js__propagate_call_exception(env, env->exception);
  else js__clear_termination_exception(env);

  if (result) *result = value;

  return 0;
}

int
js_get_string_view(js_env_t *env, js_value_t *string, js_string_encoding_t *encoding, const void **str, size_t *len, js_string_view_t **result) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  js_string_view_t *view = malloc(sizeof(js_string_view_t));

  view->value = JSValueToStringCopy(env->context, (JSValueRef) string, &exception);

  if (exception) {
    free(view);

    return js__propagate_exception_unless_pending(env, exception);
  }

  if (encoding) *encoding = js_utf16le;

  if (str) *str = JSStringGetCharactersPtr(view->value);

  if (len) *len = JSStringGetLength(view->value);

  *result = view;

  return 0;
}

int
js_release_string_view(js_env_t *env, js_string_view_t *view) {
  // Allow continuing even with a pending exception

  JSStringRelease(view->value);

  free(view);

  return 0;
}

int
js_get_callback_info(js_env_t *env, const js_callback_info_t *info, size_t *argc, js_value_t *argv[], js_value_t **receiver, void **data) {
  // Allow continuing even with a pending exception

  if (argv) {
    size_t i = 0, n = info->argc < *argc ? info->argc : *argc;

    for (; i < n; i++) {
      argv[i] = (js_value_t *) info->argv[i];
    }

    n = *argc;

    if (i < n) {
      js_value_t *undefined = (js_value_t *) JSValueMakeUndefined(env->context);

      for (; i < n; i++) {
        argv[i] = undefined;
      }
    }
  }

  if (argc) {
    *argc = info->argc;
  }

  if (receiver) {
    *receiver = (js_value_t *) info->receiver;
  }

  if (data) {
    *data = info->callback->data;
  }

  return 0;
}

int
js_get_typed_callback_info(const js_typed_callback_info_t *info, js_env_t **env, void **data) {
  // Allow continuing even with a pending exception

  return 0;
}

int
js_get_new_target(js_env_t *env, const js_callback_info_t *info, js_value_t **result) {
  // Allow continuing even with a pending exception

  *result = (js_value_t *) info->new_target;

  return 0;
}

int
js_get_arraybuffer_info(js_env_t *env, js_value_t *arraybuffer, void **pdata, size_t *plen) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  uint8_t *data = JSObjectGetArrayBufferBytesPtr(env->context, (JSObjectRef) arraybuffer, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  size_t len = JSObjectGetArrayBufferByteLength(env->context, (JSObjectRef) arraybuffer, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  if (pdata) {
    *pdata = data;
  }

  if (plen) {
    *plen = len;
  }

  return 0;
}

// https://bugs.webkit.org/show_bug.cgi?id=257709
int
js_get_sharedarraybuffer_info(js_env_t *env, js_value_t *sharedarraybuffer, void **data, size_t *len) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_get_typedarray_info(js_env_t *env, js_value_t *typedarray, js_typedarray_type_t *ptype, void **pdata, size_t *plen, js_value_t **parraybuffer, size_t *poffset) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  size_t offset;

  JSObjectRef arraybuffer;

  if (pdata || poffset) {
    offset = JSObjectGetTypedArrayByteOffset(env->context, (JSObjectRef) typedarray, &exception);

    if (exception) return js__propagate_exception_unless_pending(env, exception);
  }

  if (pdata || parraybuffer) {
    arraybuffer = JSObjectGetTypedArrayBuffer(env->context, (JSObjectRef) typedarray, &exception);

    if (exception) return js__propagate_exception_unless_pending(env, exception);
  }

  if (ptype) {
    JSTypedArrayType type = JSValueGetTypedArrayType(env->context, (JSValueRef) typedarray, &exception);

    if (exception) return js__propagate_exception_unless_pending(env, exception);

    *ptype = js__convert_to_typedarray_type(type);
  }

  if (pdata) {
    void *data = JSObjectGetArrayBufferBytesPtr(env->context, arraybuffer, &exception);

    if (exception) return js__propagate_exception_unless_pending(env, exception);

    *pdata = data + offset;
  }

  if (plen) {
    size_t len = JSObjectGetTypedArrayLength(env->context, (JSObjectRef) typedarray, &exception);

    if (exception) return js__propagate_exception_unless_pending(env, exception);

    *plen = len;
  }

  if (parraybuffer) {
    *parraybuffer = (js_value_t *) arraybuffer;

    js__attach_to_handle_scope(env, env->scope, arraybuffer);
  }

  if (poffset) {
    *poffset = offset;
  }

  return 0;
}

int
js_get_dataview_info(js_env_t *env, js_value_t *dataview, void **pdata, size_t *plen, js_value_t **parraybuffer, size_t *poffset) {
  // Allow continuing even with a pending exception

  JSValueRef exception = NULL;

  double offset = 0;
  double len = 0;

  JSValueRef arraybuffer = NULL;

  void *data = NULL;

  env->depth++;

  if (pdata || poffset) {
    offset = js__get_number(env, (JSObjectRef) dataview, "byteOffset", &exception);
  }

  if (exception == NULL && (pdata || parraybuffer)) {
    JSStringRef ref = JSStringCreateWithUTF8CString("buffer");

    arraybuffer = JSObjectGetProperty(env->context, (JSObjectRef) dataview, ref, &exception);

    JSStringRelease(ref);

    if (exception == NULL && JSValueGetTypedArrayType(env->context, arraybuffer, &exception) != kJSTypedArrayTypeArrayBuffer) {
      exception = js__make_error(env, "buffer is not an ArrayBuffer");
    }
  }

  if (exception == NULL && pdata) {
    data = JSObjectGetArrayBufferBytesPtr(env->context, (JSObjectRef) arraybuffer, &exception);
  }

  if (exception == NULL && plen) {
    len = js__get_number(env, (JSObjectRef) dataview, "byteLength", &exception);
  }

  env->depth--;

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  if (pdata) *pdata = data + (size_t) offset;

  if (plen) *plen = (size_t) len;

  if (parraybuffer) {
    *parraybuffer = (js_value_t *) arraybuffer;

    js__attach_to_handle_scope(env, env->scope, arraybuffer);
  }

  if (poffset) *poffset = (size_t) offset;

  return 0;
}

int
js_call_function(js_env_t *env, js_value_t *receiver, js_value_t *function, size_t argc, js_value_t *const argv[], js_value_t **result) {
  if (env->exception) return js__error(env);

  JSValueRef exception = NULL;

  env->depth++;

  JSValueRef value = JSObjectCallAsFunction(
    env->context,
    (JSObjectRef) function,
    (JSObjectRef) receiver,
    argc,
    (const JSValueRef *) argv,
    &exception
  );

  env->depth--;

  if (exception) return js__propagate_call_exception(env, exception);
  else js__clear_termination_exception(env);

  if (result) {
    *result = (js_value_t *) value;

    js__attach_to_handle_scope(env, env->scope, value);
  }

  return 0;
}

int
js_call_function_with_checkpoint(js_env_t *env, js_value_t *receiver, js_value_t *function, size_t argc, js_value_t *const argv[], js_value_t **result) {
  if (env->exception) return js__error(env);

  JSValueRef exception = NULL;

  env->depth++;

  JSValueRef value = JSObjectCallAsFunction(
    env->context,
    (JSObjectRef) function,
    (JSObjectRef) receiver,
    argc,
    (const JSValueRef *) argv,
    &exception
  );

  env->depth--;

  if (exception) return js__propagate_call_exception(env, exception);
  else js__clear_termination_exception(env);

  if (result) *result = (js_value_t *) value;

  return 0;
}

static void
js__queue_microtask(js_env_t *env, JSValueRef function, JSValueRef *exception) {
  JSObjectRef constructor = js__get_global_constructor(env, "Promise", exception);

  if (constructor == NULL) return;

  JSObjectRef resolve = js__get_function(env, constructor, "resolve", exception);

  if (resolve == NULL) return;

  JSValueRef promise = JSObjectCallAsFunction(env->context, resolve, constructor, 0, NULL, exception);

  if (*exception) return;

  JSObjectRef then = js__get_function(env, promise, "then", exception);

  if (then == NULL) return;

  JSValueRef argv[] = {function};

  JSObjectCallAsFunction(env->context, then, (JSObjectRef) promise, 1, argv, exception);
}

int
js_queue_microtask(js_env_t *env, js_value_t *function) {
  if (env->exception) return js__error(env);

  JSValueRef exception = NULL;

  env->depth++;

  js__queue_microtask(env, (JSValueRef) function, &exception);

  env->depth--;

  if (exception) return js__propagate_call_exception(env, exception);
  else js__clear_termination_exception(env);

  return 0;
}

static JSValueRef
js__on_microtask_call(JSContextRef context, JSObjectRef function, JSObjectRef receiver, size_t argc, const JSValueRef argv[], JSValueRef *exception) {
  int err;

  js_microtask_t *task = (js_microtask_t *) JSObjectGetPrivate(function);

  js_env_t *env = task->env;

  // JavaScriptCore still drains the microtask queue after terminating
  // execution, but a terminated environment must not run more JavaScript.
  if (env->terminated) return JSValueMakeUndefined(context);

  JSValueRef pending = env->exception;

  env->exception = NULL;

  js_handle_scope_t *scope;
  err = js_open_handle_scope(env, &scope);
  assert(err == 0);

  env->depth++;

  int native = js__enter_native(env);

  task->cb(env, task->data);

  js__exit_native(env, native);

  env->depth--;

  err = js_close_handle_scope(env, scope);
  assert(err == 0);

  // A microtask is not part of the call that queued it, so nothing is there to
  // receive its exceptions. Report them as uncaught rather than let them reject
  // the promise reaction running the microtask.
  JSValueRef error = env->exception;

  env->exception = NULL;

  if (error) js__on_uncaught_exception(env, (js_value_t *) error);

  if (pending) env->exception = pending;

  return JSValueMakeUndefined(context);
}

static void
js__on_microtask_finalize(JSObjectRef object) {
  js_microtask_t *task = (js_microtask_t *) JSObjectGetPrivate(object);

  free(task);
}

int
js_queue_microtask_with_callback(js_env_t *env, js_task_cb cb, void *data) {
  if (env->exception) return js__error(env);

  js_microtask_t *task = malloc(sizeof(js_microtask_t));

  task->env = env;
  task->cb = cb;
  task->data = data;

  JSObjectRef function = JSObjectMake(env->context, env->classes.microtask, (void *) task);

  JSValueRef exception = NULL;

  env->depth++;

  js__queue_microtask(env, function, &exception);

  env->depth--;

  if (exception) return js__propagate_call_exception(env, exception);
  else js__clear_termination_exception(env);

  return 0;
}

int
js_new_instance(js_env_t *env, js_value_t *constructor, size_t argc, js_value_t *const argv[], js_value_t **result) {
  if (env->exception) return js__error(env);

  JSValueRef exception = NULL;

  env->depth++;

  JSValueRef value = JSObjectCallAsConstructor(
    env->context,
    (JSObjectRef) constructor,
    argc,
    (const JSValueRef *) argv,
    &exception
  );

  env->depth--;

  if (exception) return js__propagate_call_exception(env, exception);
  else js__clear_termination_exception(env);

  if (result) {
    *result = (js_value_t *) value;

    js__attach_to_handle_scope(env, env->scope, value);
  }

  return 0;
}

static inline void
js__threadsafe_queue_push(js_threadsafe_queue_t *queue, void *data) {
  if (queue->len == queue->capacity) {
    size_t capacity = queue->capacity ? queue->capacity << 1u : 16;

    void **resized = realloc(queue->queue, capacity * sizeof(void *));

    if (queue->head > 0) {
      size_t head_len = queue->capacity - queue->head;

      if (head_len > 0) {
        memmove(&resized[capacity - head_len], &resized[queue->head], head_len * sizeof(void *));
      }

      queue->head = capacity - head_len;
    }

    queue->queue = resized;
    queue->capacity = capacity;
    queue->tail = (queue->head + queue->len) & (capacity - 1);
  }

  queue->queue[queue->tail] = data;
  queue->tail = (queue->tail + 1) & (queue->capacity - 1);
  queue->len++;
}

static inline bool
js__threadsafe_queue_pop(js_threadsafe_queue_t *queue, void **result) {
  if (queue->len == 0) return false;

  void *data = queue->queue[queue->head];

  queue->head = (queue->head + 1) & (queue->capacity - 1);
  queue->len--;

  if (queue->capacity > 16 && queue->len <= queue->capacity / 4) {
    size_t capacity = queue->capacity >> 1u;

    void **resized = malloc(capacity * sizeof(void *));

    for (size_t i = 0; i < queue->len; i++) {
      resized[i] = queue->queue[(queue->head + i) & (queue->capacity - 1)];
    }

    free(queue->queue);

    queue->queue = resized;
    queue->capacity = capacity;
    queue->head = 0;
    queue->tail = queue->len;
  }

  *result = data;

  return true;
}

static inline void
js__threadsafe_function_free(js_threadsafe_function_t *function) {
  uv_cond_destroy(&function->available);
  uv_mutex_destroy(&function->lock);

  free(function->queue.queue);
  free(function);
}

static void
js__on_threadsafe_function_close(uv_handle_t *handle) {
  js_threadsafe_function_t *function = handle->data;

  js_env_t *env = function->env;

  uv_mutex_lock(&function->lock);

  js_threadsafe_queue_t queue = function->queue;

  function->queue = (js_threadsafe_queue_t) {0};

  uv_mutex_unlock(&function->lock);

  void *data;

  while (js__threadsafe_queue_pop(&queue, &data)) {
    if (function->cb) function->cb(NULL, NULL, function->context, data);
  }

  free(queue.queue);

  if (function->finalize_cb) {
    function->finalize_cb(env, function->context, function->finalize_hint);
  }

  if (function->function) {
    JSValueUnprotect(env->context, function->function);
  }

  intrusive_list_remove(&env->threadsafe_functions, &function->list);

  uv_mutex_lock(&function->lock);

  function->state = js_threadsafe_function_closed;

  bool release = function->thread_count == 0;

  uv_mutex_unlock(&function->lock);

  if (release) js__threadsafe_function_free(function);

  js__release_handle(env);
}

static inline void
js__threadsafe_function_close(js_threadsafe_function_t *function) {
  if (function->handle_closing) return;

  function->handle_closing = true;

  uv_mutex_lock(&function->lock);

  if (function->state == js_threadsafe_function_open) function->state = js_threadsafe_function_closing;

  uv_cond_broadcast(&function->available);

  uv_mutex_unlock(&function->lock);

  uv_close((uv_handle_t *) &function->async, js__on_threadsafe_function_close);
}

static void
js__close_threadsafe_functions(js_env_t *env) {
  intrusive_list_for_each(next, &env->threadsafe_functions) {
    js_threadsafe_function_t *function = intrusive_entry(next, js_threadsafe_function_t, list);

    js__threadsafe_function_close(function);
  }
}

static inline bool
js__threadsafe_function_call(js_threadsafe_function_t *function) {
  int err;

  js_env_t *env = function->env;

  void *data;

  uv_mutex_lock(&function->lock);

  bool popped = !function->aborted && js__threadsafe_queue_pop(&function->queue, &data);

  if (popped) uv_cond_signal(&function->available);

  bool drained = (function->aborted || function->queue.len == 0) && function->state != js_threadsafe_function_open;

  uv_mutex_unlock(&function->lock);

  if (popped) {
    js_handle_scope_t *scope;
    err = js_open_handle_scope(env, &scope);
    assert(err == 0);

    if (function->cb) {
      function->cb(env, (js_value_t *) function->function, function->context, data);
    } else {
      js_value_t *receiver;
      err = js_get_undefined(env, &receiver);
      assert(err == 0);

      err = js_call_function(env, receiver, (js_value_t *) function->function, 0, NULL, NULL);
      (void) err;
    }

    err = js_close_handle_scope(env, scope);
    assert(err == 0);
  }

  if (drained) js__threadsafe_function_close(function);

  return popped;
}

static inline void
js__threadsafe_function_signal(js_threadsafe_function_t *function) {
  int err;

  int state = atomic_fetch_or_explicit(&function->dispatch_state, js_threadsafe_function_pending, memory_order_acq_rel);

  if (state & js_threadsafe_function_running) {
    return;
  }

  err = uv_async_send(&function->async);
  assert(err == 0);
}

static inline void
js__threadsafe_function_dispatch(js_threadsafe_function_t *function) {
  bool done = false;

  int iterations = 1024;

  while (!done && --iterations >= 0) {
    atomic_store_explicit(&function->dispatch_state, js_threadsafe_function_running, memory_order_release);

    done = js__threadsafe_function_call(function) == false;

    if (atomic_exchange_explicit(&function->dispatch_state, js_threadsafe_function_idle, memory_order_acq_rel) != js_threadsafe_function_running) {
      done = false;
    }
  }

  if (!done && !function->handle_closing) js__threadsafe_function_signal(function);
}

static void
js__on_threadsafe_function_async(uv_async_t *handle) {
  js_threadsafe_function_t *function = handle->data;

  js__threadsafe_function_dispatch(function);
}

int
js_create_threadsafe_function(js_env_t *env, js_value_t *function, size_t queue_limit, size_t initial_thread_count, js_finalize_cb finalize_cb, void *finalize_hint, void *context, js_threadsafe_function_cb cb, js_threadsafe_function_t **result) {
  if (env->exception) return js__error(env);

  int err;

  if (function == NULL && cb == NULL) {
    js_throw_error(env, NULL, "Either a function or a callback must be provided");

    return js__error(env);
  };

  if (initial_thread_count == 0) {
    js_throw_error(env, NULL, "Initial thread count must be greater than 0");

    return js__error(env);
  }

  if (env->closing) {
    js_throw_error(env, NULL, "Environment is being destroyed");

    return js__error(env);
  }

  js_threadsafe_function_t *threadsafe_function = malloc(sizeof(js_threadsafe_function_t));

  threadsafe_function->env = env;
  threadsafe_function->queue = (js_threadsafe_queue_t) {0};
  threadsafe_function->queue_limit = queue_limit;
  threadsafe_function->state = js_threadsafe_function_open;
  threadsafe_function->aborted = false;
  threadsafe_function->thread_count = initial_thread_count;
  threadsafe_function->handle_closing = false;
  threadsafe_function->context = context;
  threadsafe_function->finalize_cb = finalize_cb;
  threadsafe_function->finalize_hint = finalize_hint;
  threadsafe_function->cb = cb;

  atomic_init(&threadsafe_function->dispatch_state, js_threadsafe_function_idle);

  if (function) {
    threadsafe_function->function = (JSObjectRef) function;

    JSValueProtect(env->context, threadsafe_function->function);
  } else {
    threadsafe_function->function = NULL;
  }

  err = uv_mutex_init(&threadsafe_function->lock);
  assert(err == 0);

  err = uv_cond_init(&threadsafe_function->available);
  assert(err == 0);

  err = uv_async_init(env->loop, &threadsafe_function->async, js__on_threadsafe_function_async);
  assert(err == 0);

  threadsafe_function->async.data = threadsafe_function;

  env->active_handles++;

  intrusive_list_append(&env->threadsafe_functions, &threadsafe_function->list);

  *result = threadsafe_function;

  return 0;
}

int
js_get_threadsafe_function_context(js_threadsafe_function_t *function, void **result) {
  // Allow continuing even with a pending exception

  *result = function->context;

  return 0;
}

int
js_call_threadsafe_function(js_threadsafe_function_t *function, void *data, js_threadsafe_function_call_mode_t mode) {
  // Allow continuing even with a pending exception

  uv_mutex_lock(&function->lock);

  while (function->state == js_threadsafe_function_open && function->queue_limit > 0 && function->queue.len >= function->queue_limit) {
    if (mode == js_threadsafe_function_nonblocking) {
      uv_mutex_unlock(&function->lock);

      return js_queue_full;
    }

    uv_cond_wait(&function->available, &function->lock);
  }

  if (function->state == js_threadsafe_function_open) {
    js__threadsafe_queue_push(&function->queue, data);

    js__threadsafe_function_signal(function);

    uv_mutex_unlock(&function->lock);

    return 0;
  }

  if (function->thread_count == 0) {
    uv_mutex_unlock(&function->lock);

    return js_invalid_state;
  }

  function->thread_count--;

  bool release = function->state == js_threadsafe_function_closed && function->thread_count == 0;

  uv_mutex_unlock(&function->lock);

  if (release) js__threadsafe_function_free(function);

  return js_closing;
}

int
js_acquire_threadsafe_function(js_threadsafe_function_t *function) {
  // Allow continuing even with a pending exception

  uv_mutex_lock(&function->lock);

  if (function->state != js_threadsafe_function_open) {
    uv_mutex_unlock(&function->lock);

    return js_closing;
  }

  function->thread_count++;

  uv_mutex_unlock(&function->lock);

  return 0;
}

int
js_release_threadsafe_function(js_threadsafe_function_t *function, js_threadsafe_function_release_mode_t mode) {
  // Allow continuing even with a pending exception

  uv_mutex_lock(&function->lock);

  if (function->thread_count == 0) {
    uv_mutex_unlock(&function->lock);

    return js_invalid_state;
  }

  function->thread_count--;

  if ((function->thread_count == 0 || mode == js_threadsafe_function_abort) && function->state == js_threadsafe_function_open) {
    function->state = js_threadsafe_function_closing;
    function->aborted = mode == js_threadsafe_function_abort;

    uv_cond_broadcast(&function->available);

    js__threadsafe_function_signal(function);
  }

  bool release = function->state == js_threadsafe_function_closed && function->thread_count == 0;

  uv_mutex_unlock(&function->lock);

  if (release) js__threadsafe_function_free(function);

  return 0;
}

int
js_ref_threadsafe_function(js_env_t *env, js_threadsafe_function_t *function) {
  // Allow continuing even with a pending exception

  uv_ref((uv_handle_t *) &function->async);

  return 0;
}

int
js_unref_threadsafe_function(js_env_t *env, js_threadsafe_function_t *function) {
  // Allow continuing even with a pending exception

  uv_unref((uv_handle_t *) &function->async);

  return 0;
}

int
js_add_teardown_callback(js_env_t *env, js_teardown_cb callback, void *data) {
  if (env->exception) return js__error(env);

  if (env->destroying) {
    js_throw_error(env, NULL, "Teardown queue has already drained");

    return js__error(env);
  }

  intrusive_list_for_each(next, &env->teardown_queue.tasks) {
    js_teardown_task_t *task = intrusive_entry(next, js_teardown_task_t, list);

    if (task->type == js_immediate_teardown && task->immediate.cb == callback && task->data == data) {
      js_throw_error(env, NULL, "Teardown callback has already been registered");

      return js__error(env);
    }
  }

  js_teardown_task_t *task = malloc(sizeof(js_teardown_task_t));

  task->type = js_immediate_teardown;
  task->immediate.cb = callback;
  task->data = data;

  intrusive_list_prepend(&env->teardown_queue.tasks, &task->list);

  return 0;
}

int
js_remove_teardown_callback(js_env_t *env, js_teardown_cb callback, void *data) {
  if (env->exception) return js__error(env);

  if (env->destroying) return 0;

  intrusive_list_for_each(next, &env->teardown_queue.tasks) {
    js_teardown_task_t *task = intrusive_entry(next, js_teardown_task_t, list);

    if (task->type == js_immediate_teardown && task->immediate.cb == callback && task->data == data) {
      intrusive_list_remove(&env->teardown_queue.tasks, &task->list);

      free(task);

      return 0;
    }
  }

  js_throw_error(env, NULL, "Teardown callback has not been registered");

  return js__error(env);
}

int
js_add_deferred_teardown_callback(js_env_t *env, js_deferred_teardown_cb callback, void *data, js_deferred_teardown_t **result) {
  if (env->exception) return js__error(env);

  if (env->destroying) {
    js_throw_error(env, NULL, "Teardown queue has already drained");

    return js__error(env);
  }

  intrusive_list_for_each(next, &env->teardown_queue.tasks) {
    js_teardown_task_t *task = intrusive_entry(next, js_teardown_task_t, list);

    if (task->type == js_deferred_teardown && task->deferred.cb == callback && task->data == data) {
      js_throw_error(env, NULL, "Teardown callback has already been registered");

      return js__error(env);
    }
  }

  js_teardown_task_t *task = malloc(sizeof(js_teardown_task_t));

  task->type = js_deferred_teardown;
  task->deferred.cb = callback;
  task->deferred.handle.env = env;
  task->data = data;

  intrusive_list_prepend(&env->teardown_queue.tasks, &task->list);

  env->refs++;

  if (result) *result = &task->deferred.handle;

  return 0;
}

int
js_finish_deferred_teardown_callback(js_deferred_teardown_t *handle) {
  // Allow continuing even with a pending exception

  int err;

  js_env_t *env = handle->env;

  intrusive_list_for_each(next, &env->teardown_queue.tasks) {
    js_teardown_task_t *task = intrusive_entry(next, js_teardown_task_t, list);

    if (task->type == js_deferred_teardown && &task->deferred.handle == handle) {
      intrusive_list_remove(&env->teardown_queue.tasks, &task->list);

      if (--env->refs == 0 && env->destroying) {
        err = uv_async_send(&env->teardown);
        assert(err == 0);
      }

      free(task);

      return 0;
    }
  }

  return js_invalid_state;
}

int
js_throw(js_env_t *env, js_value_t *error) {
  if (env->exception) return js__error(env);

  env->exception = (JSValueRef) error;

  return 0;
}

static inline int
js__vformat(char **result, size_t *size, const char *message, va_list args) {
  va_list args_copy;
  va_copy(args_copy, args);

  int res = vsnprintf(NULL, 0, message, args_copy);

  va_end(args_copy);

  if (res < 0) return res;

  *size = res + 1 /* NULL */;
  *result = malloc(*size);

  va_copy(args_copy, args);

  vsnprintf(*result, *size, message, args_copy);

  va_end(args_copy);

  return 0;
}

int
js_throw_error(js_env_t *env, const char *code, const char *message) {
  if (env->exception) return js__error(env);

  JSValueRef exception = NULL;

  JSStringRef ref = JSStringCreateWithUTF8CString(message);

  JSValueRef argv[] = {JSValueMakeString(env->context, ref)};

  JSStringRelease(ref);

  JSObjectRef error = JSObjectMakeError(env->context, 1, argv, &exception);

  if (exception) return js__propagate_exception_unless_pending(env, exception);

  if (code) {
    ref = JSStringCreateWithUTF8CString(code);

    JSValueRef value = JSValueMakeString(env->context, ref);

    JSStringRelease(ref);

    int err = js__set_code(env, error, value);

    if (err < 0) return err;
  }

  env->exception = error;

  js__propagate_exception(env);

  return 0;
}

int
js_throw_verrorf(js_env_t *env, const char *code, const char *message, va_list args) {
  if (env->exception) return js__error(env);

  int err;

  size_t len;
  char *formatted;
  err = js__vformat(&formatted, &len, message, args);
  assert(err == 0);

  err = js_throw_error(env, code, formatted);

  free(formatted);

  return err;
}

int
js_throw_errorf(js_env_t *env, const char *code, const char *message, ...) {
  if (env->exception) return js__error(env);

  int err;

  va_list args;
  va_start(args, message);

  err = js_throw_verrorf(env, code, message, args);

  va_end(args);

  return err;
}

int
js_throw_type_error(js_env_t *env, const char *code, const char *message) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString(message);

  JSValueRef argv[] = {JSValueMakeString(env->context, ref)};

  JSStringRelease(ref);

  JSObjectRef error = js__construct_global(env, "TypeError", 1, argv, &env->exception);

  if (env->exception) return js__propagate_exception(env);

  if (code) {
    ref = JSStringCreateWithUTF8CString(code);

    JSValueRef value = JSValueMakeString(env->context, ref);

    JSStringRelease(ref);

    int err = js__set_code(env, error, value);

    if (err < 0) return err;
  }

  env->exception = error;

  js__propagate_exception(env);

  return 0;
}

int
js_throw_type_verrorf(js_env_t *env, const char *code, const char *message, va_list args) {
  if (env->exception) return js__error(env);

  int err;

  size_t len;
  char *formatted;
  err = js__vformat(&formatted, &len, message, args);
  assert(err == 0);

  err = js_throw_type_error(env, code, formatted);

  free(formatted);

  return err;
}

int
js_throw_type_errorf(js_env_t *env, const char *code, const char *message, ...) {
  if (env->exception) return js__error(env);

  int err;

  va_list args;
  va_start(args, message);

  err = js_throw_type_verrorf(env, code, message, args);

  va_end(args);

  return err;
}

int
js_throw_range_error(js_env_t *env, const char *code, const char *message) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString(message);

  JSValueRef argv[] = {JSValueMakeString(env->context, ref)};

  JSStringRelease(ref);

  JSObjectRef error = js__construct_global(env, "RangeError", 1, argv, &env->exception);

  if (env->exception) return js__propagate_exception(env);

  if (code) {
    ref = JSStringCreateWithUTF8CString(code);

    JSValueRef value = JSValueMakeString(env->context, ref);

    JSStringRelease(ref);

    int err = js__set_code(env, error, value);

    if (err < 0) return err;
  }

  env->exception = error;

  js__propagate_exception(env);

  return 0;
}

int
js_throw_range_verrorf(js_env_t *env, const char *code, const char *message, va_list args) {
  if (env->exception) return js__error(env);

  int err;

  size_t len;
  char *formatted;
  err = js__vformat(&formatted, &len, message, args);
  assert(err == 0);

  err = js_throw_range_error(env, code, formatted);

  free(formatted);

  return err;
}

int
js_throw_range_errorf(js_env_t *env, const char *code, const char *message, ...) {
  if (env->exception) return js__error(env);

  int err;

  va_list args;
  va_start(args, message);

  err = js_throw_range_verrorf(env, code, message, args);

  va_end(args);

  return err;
}

int
js_throw_syntax_error(js_env_t *env, const char *code, const char *message) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString(message);

  JSValueRef argv[] = {JSValueMakeString(env->context, ref)};

  JSStringRelease(ref);

  JSObjectRef error = js__construct_global(env, "SyntaxError", 1, argv, &env->exception);

  if (env->exception) return js__propagate_exception(env);

  if (code) {
    ref = JSStringCreateWithUTF8CString(code);

    JSValueRef value = JSValueMakeString(env->context, ref);

    JSStringRelease(ref);

    int err = js__set_code(env, error, value);

    if (err < 0) return err;
  }

  env->exception = error;

  js__propagate_exception(env);

  return 0;
}

int
js_throw_syntax_verrorf(js_env_t *env, const char *code, const char *message, va_list args) {
  if (env->exception) return js__error(env);

  int err;

  size_t len;
  char *formatted;
  err = js__vformat(&formatted, &len, message, args);
  assert(err == 0);

  err = js_throw_syntax_error(env, code, formatted);

  free(formatted);

  return err;
}

int
js_throw_syntax_errorf(js_env_t *env, const char *code, const char *message, ...) {
  if (env->exception) return js__error(env);

  int err;

  va_list args;
  va_start(args, message);

  err = js_throw_syntax_verrorf(env, code, message, args);

  va_end(args);

  return err;
}

int
js_throw_reference_error(js_env_t *env, const char *code, const char *message) {
  if (env->exception) return js__error(env);

  JSStringRef ref = JSStringCreateWithUTF8CString(message);

  JSValueRef argv[] = {JSValueMakeString(env->context, ref)};

  JSStringRelease(ref);

  JSObjectRef error = js__construct_global(env, "ReferenceError", 1, argv, &env->exception);

  if (env->exception) return js__propagate_exception(env);

  if (code) {
    ref = JSStringCreateWithUTF8CString(code);

    JSValueRef value = JSValueMakeString(env->context, ref);

    JSStringRelease(ref);

    int err = js__set_code(env, error, value);

    if (err < 0) return err;
  }

  env->exception = error;

  js__propagate_exception(env);

  return 0;
}

int
js_throw_reference_verrorf(js_env_t *env, const char *code, const char *message, va_list args) {
  if (env->exception) return js__error(env);

  int err;

  size_t len;
  char *formatted;
  err = js__vformat(&formatted, &len, message, args);
  assert(err == 0);

  err = js_throw_reference_error(env, code, formatted);

  free(formatted);

  return err;
}

int
js_throw_reference_errorf(js_env_t *env, const char *code, const char *message, ...) {
  if (env->exception) return js__error(env);

  int err;

  va_list args;
  va_start(args, message);

  err = js_throw_syntax_verrorf(env, code, message, args);

  va_end(args);

  return err;
}

int
js_is_exception_pending(js_env_t *env, bool *result) {
  // Allow continuing even with a pending exception

  *result = env->exception != NULL;

  return 0;
}

int
js_get_and_clear_last_exception(js_env_t *env, js_value_t **result) {
  // Allow continuing even with a pending exception

  if (env->exception == NULL) return js_get_undefined(env, result);

  *result = (js_value_t *) env->exception;

  js__attach_to_handle_scope(env, env->scope, env->exception);

  env->exception = NULL;

  return 0;
}

int
js_fatal_exception(js_env_t *env, js_value_t *error) {
  // Allow continuing even with a pending exception

  if (env->callbacks.uncaught_exception == NULL) return 0;

  js__on_uncaught_exception(env, error);

  return 0;
}

int
js_terminate_execution(js_env_t *env) {
  // Allow continuing even with a pending exception

  JSContextGroupSetExecutionTimeLimit(env->group, 0, js__on_execution_time_limit, env);

  return 0;
}

int
js_adjust_external_memory(js_env_t *env, int64_t change_in_bytes, int64_t *result) {
  // Allow continuing even with a pending exception

  env->external_memory += change_in_bytes;

  if (change_in_bytes > 0) {
    JSReportExtraMemoryCost(env->context, change_in_bytes);
  }

  if (result) *result = env->external_memory;

  return 0;
}

int
js_request_garbage_collection(js_env_t *env) {
  // Allow continuing even with a pending exception

  if (env->platform->options.expose_garbage_collection) {
    JSSynchronousGarbageCollectForDebugging(env->context);
  }

  return 0;
}

int
js_enable_garbage_collection_tracking(js_env_t *env, const js_garbage_collection_tracking_options_t *options, void *data, js_garbage_collection_tracking_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_disable_garbage_collection_tracking(js_env_t *env, js_garbage_collection_tracking_t *tracking) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_get_heap_statistics(js_env_t *env, js_heap_statistics_t *result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_get_heap_space_statistics(js_env_t *env, js_heap_space_statistics_t statistics[], size_t len, size_t offset, size_t *result) {
  if (result) *result = 0;

  return 0;
}

int
js_create_inspector(js_env_t *env, js_inspector_t **result) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_destroy_inspector(js_env_t *env, js_inspector_t *inspector) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_on_inspector_response(js_env_t *env, js_inspector_t *inspector, js_inspector_message_cb cb, void *data) {
  return 0;
}

int
js_on_inspector_paused(js_env_t *env, js_inspector_t *inspector, js_inspector_paused_cb cb, void *data) {
  return 0;
}

int
js_connect_inspector(js_env_t *env, js_inspector_t *inspector) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_send_inspector_request(js_env_t *env, js_inspector_t *inspector, const char *message, size_t len) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_attach_context_to_inspector(js_env_t *env, js_inspector_t *inspector, js_context_t *context, const char *name, size_t len) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}

int
js_detach_context_from_inspector(js_env_t *env, js_inspector_t *inspector, js_context_t *context) {
  js_throw_error(env, NULL, "Unsupported operation");

  return js__error(env);
}
