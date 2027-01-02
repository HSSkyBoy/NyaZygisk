#!/usr/bin/env python3

import os
import sys

primitives = ['jint', 'jboolean', 'jlong']

class JType:
    def __init__(self, cpp, jni):
        self.cpp = cpp
        self.jni = jni


class JArray(JType):
    def __init__(self, type):
        if type.cpp in primitives:
            name = type.cpp + 'Array'
        else:
            name = 'jobjectArray'
        super().__init__(name, '[' + type.jni)


class Argument:
    def __init__(self, name, type, set_arg = False):
        self.name = name
        self.type = type
        self.set_arg = set_arg

    def cpp(self):
        return f'{self.type.cpp} {self.name}'

# Args we don't care, give it an auto generated name
class Anon(Argument):
    cnt = 0
    def __init__(self, type):
        super().__init__(f'_{Anon.cnt}', type)
        Anon.cnt += 1

class Return:
    def __init__(self, value, type):
        self.value = value
        self.type = type

class Method:
    def __init__(self, name, ret, args):
        self.name = name
        self.ret = ret
        self.args = args

    def cpp(self):
        return ', '.join(map(lambda x: x.cpp(), self.args))

    def name_list(self):
        return ', '.join(map(lambda x: x.name, self.args))

    def jni(self):
        args = ''.join(map(lambda x: x.type.jni, self.args))
        return f'({args}){self.ret.type.jni}'

    def body(self, name, i):
        return ''

class JNIHook(Method):
    def __init__(self, ver, ret, args):
        name = f'{self.base_name()}_{ver}'
        super().__init__(name, ret, args)

    def base_name(self):
        return ''

    def orig_method(self, name, i):
        params = f'JNIEnv *env, jclass clazz, {self.cpp()}' if self.args else 'JNIEnv *env, jclass clazz'
        return f'reinterpret_cast<{self.ret.type.cpp}(*)({params})>(g_hook->{name}_methods[{i}].fnPtr)'

def ind(i):
    return '\n' + '    ' * i

# Common types
jint = JType('jint', 'I')
jintArray = JArray(jint)
jstring = JType('jstring', 'Ljava/lang/String;')
jboolean = JType('jboolean', 'Z')
jlong = JType('jlong', 'J')
jlongArray = JArray(jlong)
void = JType('void', 'V')

class ForkAndSpec(JNIHook):
    def __init__(self, ver, args, arg_exprs = None):
        super().__init__(ver, Return('ctx.pid', jint), args)
        self.arg_exprs = arg_exprs or {}

    def base_name(self):
        return 'nativeForkAndSpecialize'

    def init_args(self):
        return 'AppSpecializeArgs_v5 args(uid, gid, gids, runtime_flags, rlimits, mount_external, se_info, nice_name, instruction_set, app_data_dir);'

    def body(self, name, i):
        decl = ''
        decl += ind(3) + self.init_args()
        for a in self.args:
            if a.name in self.arg_exprs:
                decl += ind(3) + f'args.{a.name} = {self.arg_exprs[a.name]};'
            elif a.set_arg:
                decl += ind(3) + f'args.{a.name} = &{a.name};'
        decl += ind(3) + 'ZygiskContext ctx(env, &args);'
        decl += ind(3) + f'ctx.{self.base_name()}_pre();'
        call_args = f'env, clazz, {self.name_list()}' if self.args else 'env, clazz'
        decl += ind(3) + self.orig_method(name, i) + '('
        decl += ind(4) + call_args
        decl += ind(3) + ');'
        decl += ind(3) + f'ctx.{self.base_name()}_post();'
        return decl

class SpecApp(ForkAndSpec):
    def __init__(self, ver, args, arg_exprs = None):
        super().__init__(ver, args, arg_exprs)
        self.ret = Return('', void)

    def base_name(self):
        return 'nativeSpecializeAppProcess'

class ForkServer(ForkAndSpec):
    def base_name(self):
        return 'nativeForkSystemServer'

    def init_args(self):
        return 'ServerSpecializeArgs_v1 args(uid, gid, gids, runtime_flags, permitted_capabilities, effective_capabilities);'

class ZygoteInitMount(JNIHook):
    def __init__(self, ver, method_name, args):
        self._base_name = method_name
        super().__init__(ver, Return('', void), args)

    def base_name(self):
        return self._base_name

    def body(self, name, i):
        call_args = f'env, clazz, {self.name_list()}' if self.args else 'env, clazz'
        decl = ''
        decl += ind(3) + 'const auto mount_init_guard = g_hook != nullptr'
        decl += ind(4) + '? g_hook->enter_zygote_mount_init()'
        decl += ind(4) + ': HookContext::ScopedZygoteMountInit{};'
        decl += ind(3) + self.orig_method(name, i) + '('
        decl += ind(4) + call_args
        decl += ind(3) + ');'
        return decl

# Common args
uid = Argument('uid', jint)
gid = Argument('gid', jint)
gids = Argument('gids', jintArray)
runtime_flags = Argument('runtime_flags', jint)
rlimits = Argument('rlimits', JArray(jintArray))
mount_external = Argument('mount_external', jint)
se_info = Argument('se_info', jstring)
nice_name = Argument('nice_name', jstring)
fds_to_close = Argument('fds_to_close', jintArray)
instruction_set = Argument('instruction_set', jstring)
app_data_dir = Argument('app_data_dir', jstring)

# o
fds_to_ignore = Argument('fds_to_ignore', jintArray, True)

# p
is_child_zygote = Argument('is_child_zygote', jboolean, True)

# q_alt
is_top_app = Argument('is_top_app', jboolean, True)

# xr
is_perception_app = Argument('is_perception_app', jboolean)

# r
pkg_data_info_list = Argument('pkg_data_info_list', JArray(jstring), True)
whitelisted_data_info_list = Argument('whitelisted_data_info_list', JArray(jstring), True)
mount_data_dirs = Argument('mount_data_dirs', jboolean, True)
mount_storage_dirs = Argument('mount_storage_dirs', jboolean, True)

# u
mount_sysprop_overrides = Argument('mount_sysprop_overrides', jboolean, True)

# c
use_fifo_ui = Argument('use_fifo_ui', jboolean)
cgroup_uid = Argument('cgroup_uid', jint)

# server
permitted_capabilities = Argument('permitted_capabilities', jlong)
effective_capabilities = Argument('effective_capabilities', jlong)

# Method definitions
fas_l = ForkAndSpec('l', [uid, gid, gids, runtime_flags, rlimits, mount_external,
    se_info, nice_name, fds_to_close, instruction_set, app_data_dir])

fas_o = ForkAndSpec('o', [uid, gid, gids, runtime_flags, rlimits, mount_external,
    se_info, nice_name, fds_to_close, fds_to_ignore, instruction_set, app_data_dir])

fas_p = ForkAndSpec('p', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info,
    nice_name, fds_to_close, fds_to_ignore, is_child_zygote, instruction_set, app_data_dir])

fas_q_alt = ForkAndSpec('q_alt', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info,
    nice_name, fds_to_close, fds_to_ignore, is_child_zygote, instruction_set, app_data_dir, is_top_app])

fas_r = ForkAndSpec('r', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info,
    nice_name, fds_to_close, fds_to_ignore, is_child_zygote, instruction_set, app_data_dir, is_top_app,
    pkg_data_info_list, whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs])

fas_u = ForkAndSpec('u', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info,
    nice_name, fds_to_close, fds_to_ignore, is_child_zygote, instruction_set, app_data_dir, is_top_app,
    pkg_data_info_list, whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides])

# Android 17 added use_fifo_ui after is_top_app; Samsung API <= 36 (One UI 8 / B)
# shares the exact same JNI signature with an extra boolean inserted BEFORE is_top_app.
# Disambiguate at runtime inside a single entry so RegisterNatives can never clobber it.
fas_c = ForkAndSpec('c', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info,
    nice_name, fds_to_close, fds_to_ignore, is_child_zygote, instruction_set, app_data_dir, is_top_app,
    use_fifo_ui, pkg_data_info_list, whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs,
    mount_sysprop_overrides],
    arg_exprs={'is_top_app': 'is_samsung_b_zygote() ? &use_fifo_ui : &is_top_app'})

# OEM variants appending a trailing jstring parameter (seen in ZN 1.5.3-880/891)
fas_u_oem_str = ForkAndSpec('u_oem_str', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info,
    nice_name, fds_to_close, fds_to_ignore, is_child_zygote, instruction_set, app_data_dir, is_top_app,
    pkg_data_info_list, whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs,
    mount_sysprop_overrides, Anon(jstring)])

fas_c_oem_str = ForkAndSpec('c_oem_str', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info,
    nice_name, fds_to_close, fds_to_ignore, is_child_zygote, instruction_set, app_data_dir, is_top_app,
    use_fifo_ui, pkg_data_info_list, whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs,
    mount_sysprop_overrides, Anon(jstring)])

# Android 17 QPR2 inserted cgroup_uid between uid and gid
fas_c_qpr2 = ForkAndSpec('c_qpr2', [uid, cgroup_uid, gid, gids, runtime_flags, rlimits, mount_external,
    se_info, nice_name, fds_to_close, fds_to_ignore, is_child_zygote, instruction_set, app_data_dir,
    is_top_app, use_fifo_ui, pkg_data_info_list, whitelisted_data_info_list, mount_data_dirs,
    mount_storage_dirs, mount_sysprop_overrides])

fas_samsung_m = ForkAndSpec('samsung_m', [uid, gid, gids, runtime_flags, rlimits, mount_external,
    se_info, Anon(jint), Anon(jint), nice_name, fds_to_close, instruction_set, app_data_dir])

fas_samsung_n = ForkAndSpec('samsung_n', [uid, gid, gids, runtime_flags, rlimits, mount_external,
    se_info, Anon(jint), Anon(jint), nice_name, fds_to_close, instruction_set, app_data_dir, Anon(jint)])

fas_samsung_o = ForkAndSpec('samsung_o', [uid, gid, gids, runtime_flags, rlimits, mount_external,
    se_info, Anon(jint), Anon(jint), nice_name, fds_to_close, fds_to_ignore, instruction_set, app_data_dir])

fas_samsung_p = ForkAndSpec('samsung_p', [uid, gid, gids, runtime_flags, rlimits, mount_external,
    se_info, Anon(jint), Anon(jint), nice_name, fds_to_close, fds_to_ignore, is_child_zygote,
    instruction_set, app_data_dir])

fas_grapheneos_u = ForkAndSpec('grapheneos_u', [uid, gid, gids, runtime_flags, rlimits, mount_external,
    se_info, nice_name, fds_to_close, fds_to_ignore, is_child_zygote, instruction_set, app_data_dir,
    is_top_app, pkg_data_info_list, whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs,
    mount_sysprop_overrides, Anon(jlongArray)])

# GrapheneOS 16 QPR2 added use_fifo_ui while keeping extraLongArgs at the end
fas_grapheneos_16_qpr2 = ForkAndSpec('grapheneos_16_qpr2', [uid, gid, gids, runtime_flags, rlimits,
    mount_external, se_info, nice_name, fds_to_close, fds_to_ignore, is_child_zygote, instruction_set,
    app_data_dir, is_top_app, use_fifo_ui, pkg_data_info_list, whitelisted_data_info_list,
    mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides, Anon(jlongArray)])

# GrapheneOS 17 moved extraLongArgs to the front and added a use_fifo_ui boolean
fas_grapheneos_17 = ForkAndSpec('grapheneos_17', [Anon(jlongArray), uid, gid, gids, runtime_flags, rlimits,
    mount_external, se_info, nice_name, fds_to_close, fds_to_ignore, is_child_zygote, instruction_set,
    app_data_dir, is_top_app, Anon(jboolean), pkg_data_info_list, whitelisted_data_info_list,
    mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides])

# GrapheneOS 17 QPR2 combines the leading extraLongArgs with Android 17 QPR2 cgroup_uid.
fas_grapheneos_17_qpr2 = ForkAndSpec('grapheneos_17_qpr2', [Anon(jlongArray), uid, cgroup_uid, gid,
    gids, runtime_flags, rlimits, mount_external, se_info, nice_name, fds_to_close, fds_to_ignore,
    is_child_zygote, instruction_set, app_data_dir, is_top_app, Anon(jboolean), pkg_data_info_list,
    whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides])

spec_q = SpecApp('q', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info,
    nice_name, is_child_zygote, instruction_set, app_data_dir])

spec_q_alt = SpecApp('q_alt', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info,
    nice_name, is_child_zygote, instruction_set, app_data_dir, is_top_app])

spec_r = SpecApp('r', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info, nice_name,
    is_child_zygote, instruction_set, app_data_dir, is_top_app, pkg_data_info_list,
    whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs])

spec_u = SpecApp('u', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info, nice_name,
    is_child_zygote, instruction_set, app_data_dir, is_top_app, pkg_data_info_list,
    whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides])

# OEM variant appending a trailing jstring parameter (seen in ZN 1.5.3-880/891)
spec_u_oem_str = SpecApp('u_oem_str', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info,
    nice_name, is_child_zygote, instruction_set, app_data_dir, is_top_app, pkg_data_info_list,
    whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides,
    Anon(jstring)])

# Android 17 / OEM variants adding use_fifo_ui (or Samsung One UI 8 boolean before is_top_app)
spec_c = SpecApp('c', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info, nice_name,
    is_child_zygote, instruction_set, app_data_dir, is_top_app, use_fifo_ui, pkg_data_info_list,
    whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides],
    arg_exprs={'is_top_app': 'is_samsung_b_zygote() ? &use_fifo_ui : &is_top_app'})

spec_c_oem_str = SpecApp('c_oem_str', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info,
    nice_name, is_child_zygote, instruction_set, app_data_dir, is_top_app, use_fifo_ui,
    pkg_data_info_list, whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs,
    mount_sysprop_overrides, Anon(jstring)])

# Android 17 QPR2 inserted cgroup_uid between uid and gid; Android 17 itself keeps the u signature
spec_c_qpr2 = SpecApp('c_qpr2', [uid, cgroup_uid, gid, gids, runtime_flags, rlimits, mount_external,
    se_info, nice_name, is_child_zygote, instruction_set, app_data_dir, is_top_app, pkg_data_info_list,
    whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides])

# Android XR adds is_perception_app after is_top_app without mount_sysprop_overrides
spec_xr_u = SpecApp('xr_u', [uid, gid, gids, runtime_flags, rlimits, mount_external, se_info,
    nice_name, is_child_zygote, instruction_set, app_data_dir, is_top_app, is_perception_app,
    pkg_data_info_list, whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs])

spec_samsung_q = SpecApp('samsung_q', [uid, gid, gids, runtime_flags, rlimits, mount_external,
    se_info, Anon(jint), Anon(jint), nice_name, is_child_zygote, instruction_set, app_data_dir])

spec_grapheneos_u = SpecApp('grapheneos_u', [uid, gid, gids, runtime_flags, rlimits, mount_external,
    se_info, nice_name, is_child_zygote, instruction_set, app_data_dir, is_top_app, pkg_data_info_list,
    whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides, Anon(jlongArray)])

# GrapheneOS 17 moved extraLongArgs to the front
spec_grapheneos_17 = SpecApp('grapheneos_17', [Anon(jlongArray), uid, gid, gids, runtime_flags, rlimits,
    mount_external, se_info, nice_name, is_child_zygote, instruction_set, app_data_dir, is_top_app,
    pkg_data_info_list, whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides])

# GrapheneOS 17 QPR2 also inserts cgroup_uid after uid in the USAP specialization path.
spec_grapheneos_17_qpr2 = SpecApp('grapheneos_17_qpr2', [Anon(jlongArray), uid, cgroup_uid, gid,
    gids, runtime_flags, rlimits, mount_external, se_info, nice_name, is_child_zygote,
    instruction_set, app_data_dir, is_top_app, pkg_data_info_list, whitelisted_data_info_list,
    mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides])

server_l = ForkServer('l', [uid, gid, gids, runtime_flags, rlimits,
    permitted_capabilities, effective_capabilities])

server_samsung_q = ForkServer('samsung_q', [uid, gid, gids, runtime_flags, Anon(jint), Anon(jint), rlimits,
    permitted_capabilities, effective_capabilities])

# Zygote early mount namespace init hooks (one matches per Android version)
init_mount_o = ZygoteInitMount('o', 'nativeUnmountStorageOnInit', [])
init_mount_r = ZygoteInitMount('r', 'nativeInitNativeState', [Anon(jboolean)])
init_mount_t = ZygoteInitMount('t', 'nativeInitNativeState', [Anon(jint), Anon(jint)])

def gen_jni_def(name, methods):
    seen = {}
    for m in methods:
        key = (m.base_name(), m.jni())
        if key in seen:
            raise AssertionError(
                f'Duplicate JNI signature in {name}_methods: {key[0]}{key[1]} '
                f'({seen[key]} vs {m.name})'
            )
        seen[key] = m.name

    decl = ''
    decl += ind(0) + f'std::array<JNINativeMethod, {len(methods)}> {name}_methods = {{{{'
    for i, m in enumerate(methods):
        params = f'JNIEnv *env, jclass clazz, {m.cpp()}' if m.args else 'JNIEnv *env, jclass clazz'
        decl += ind(1) + '{'
        decl += ind(2) + f'"{m.base_name()}",'
        decl += ind(2) + f'"{m.jni()}",'
        decl += ind(2) + f'(void *) +[] [[clang::no_stack_protector]] ({params}) static -> {m.ret.type.cpp} {{'
        decl += m.body(name, i)
        if m.ret.value:
            decl += ind(3) + f'return {m.ret.value};'
        decl += ind(2) + '}'
        decl += ind(1) + '},'
    decl += ind(0) + '}};'
    decl += ind(0)

    return decl


def render_header():
    parts = [
        '// Generated by gen_jni_hooks.py\n',
        gen_jni_def('zygote', [
            fas_l, fas_o, fas_p, fas_q_alt, fas_r, fas_u, fas_u_oem_str, fas_c, fas_c_oem_str,
            fas_c_qpr2, fas_samsung_m, fas_samsung_n, fas_samsung_o, fas_samsung_p,
            fas_grapheneos_u, fas_grapheneos_16_qpr2, fas_grapheneos_17, fas_grapheneos_17_qpr2,
            spec_q, spec_q_alt, spec_r, spec_u, spec_u_oem_str, spec_c, spec_c_oem_str,
            spec_c_qpr2, spec_xr_u, spec_samsung_q,
            spec_grapheneos_u, spec_grapheneos_17, spec_grapheneos_17_qpr2,
            server_l, server_samsung_q, init_mount_o, init_mount_r, init_mount_t]),
        '\n',
    ]
    return ''.join(parts)


if __name__ == '__main__':
    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'jni_hooks.hpp')
    generated = render_header()
    if '--check' in sys.argv[1:]:
        with open(out_path, 'r', encoding='utf-8', newline='') as f:
            existing = f.read()
        if existing != generated:
            sys.stderr.write(f'{out_path} is out of date; regenerate with gen_jni_hooks.py\n')
            sys.exit(1)
    else:
        with open(out_path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(generated)
