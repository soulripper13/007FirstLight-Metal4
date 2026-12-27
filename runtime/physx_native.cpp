#include "recomp_runtime.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace recomp {

namespace {

struct Vec3 { float x, y, z; };
struct Quat { float x, y, z, w; };
struct Transform { Quat q; Vec3 p; };

Vec3 read_vec3(CpuContext*, uint64_t va) {
    Vec3 v{0.0f, 0.0f, 0.0f};
    if (va) std::memcpy(&v, translate_va(va), sizeof(v));
    return v;
}

float dot3(Vec3 a, Vec3 b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
Vec3 cross3(Vec3 a, Vec3 b) { return {a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x}; }
Vec3 sub3(Vec3 a, Vec3 b) { return {a.x - b.x, a.y - b.y, a.z - b.z}; }
Vec3 add3(Vec3 a, Vec3 b) { return {a.x + b.x, a.y + b.y, a.z + b.z}; }
Vec3 mul3(Vec3 a, float s) { return {a.x * s, a.y * s, a.z * s}; }

Quat shortest_rotation(Vec3 from, Vec3 to) {
    const float d = std::clamp(dot3(from, to), -1.0f, 1.0f);
    if (d > 0.999999f) return {0.0f, 0.0f, 0.0f, 1.0f};
    if (d < -0.999999f) {
        Vec3 axis = cross3({1.0f, 0.0f, 0.0f}, from);
        if (dot3(axis, axis) < 1e-6f) axis = cross3({0.0f, 1.0f, 0.0f}, from);
        const float inv = 1.0f / std::sqrt(std::max(dot3(axis, axis), 1e-12f));
        return {axis.x * inv, axis.y * inv, axis.z * inv, 0.0f};
    }
    const Vec3 c = cross3(from, to);
    const float s = std::sqrt((1.0f + d) * 2.0f);
    const float invs = 1.0f / s;
    return {c.x * invs, c.y * invs, c.z * invs, s * 0.5f};
}

// Win64 sret convention: RCX = hidden return ptr, RDX = arg0, R8 = arg1, R9 = arg2
void shim_PxShortestRotation(CpuContext* ctx) {
    const uint64_t ret_va = win64_arg(ctx, 0);
    const Vec3 from = read_vec3(ctx, win64_arg(ctx, 1));
    const Vec3 to = read_vec3(ctx, win64_arg(ctx, 2));
    const Quat q = shortest_rotation(from, to);
    if (ret_va) std::memcpy(translate_va(ret_va), &q, sizeof(q));
    ctx->rax = ret_va;
}

void shim_PxTransformFromSegment(CpuContext* ctx) {
    const uint64_t ret_va = win64_arg(ctx, 0);
    const Vec3 p0 = read_vec3(ctx, win64_arg(ctx, 1));
    const Vec3 p1 = read_vec3(ctx, win64_arg(ctx, 2));
    const uint64_t half_ext_va = win64_arg(ctx, 3);
    const Vec3 diff = sub3(p1, p0);
    const float len = std::sqrt(dot3(diff, diff));
    const float half_ext = len * 0.5f;
    if (half_ext_va) std::memcpy(translate_va(half_ext_va), &half_ext, sizeof(float));
    Transform tf{};
    tf.p = mul3(add3(p0, p1), 0.5f);
    if (len > 1e-6f) {
        tf.q = shortest_rotation({1.0f, 0.0f, 0.0f}, mul3(diff, 1.0f / len));
    } else {
        tf.q = {0.0f, 0.0f, 0.0f, 1.0f};
    }
    if (ret_va) std::memcpy(translate_va(ret_va), &tf, sizeof(tf));
    ctx->rax = ret_va;
}

void shim_distanceSegmentSegmentSquared(CpuContext* ctx) {
    const Vec3 p0 = read_vec3(ctx, win64_arg(ctx, 0));
    const Vec3 d0 = read_vec3(ctx, win64_arg(ctx, 1));
    const Vec3 p1 = read_vec3(ctx, win64_arg(ctx, 2));
    const Vec3 d1 = read_vec3(ctx, win64_arg(ctx, 3));
    const uint64_t s_va = win64_arg(ctx, 4);
    const uint64_t t_va = win64_arg(ctx, 5);

    const Vec3 r = sub3(p0, p1);
    const float a = dot3(d0, d0);
    const float e = dot3(d1, d1);
    const float f = dot3(d1, r);
    float s = 0.0f, t = 0.0f;
    if (a <= 1e-12f && e <= 1e-12f) {
        s = t = 0.0f;
    } else if (a <= 1e-12f) {
        s = 0.0f; t = std::clamp(f / e, 0.0f, 1.0f);
    } else {
        const float c = dot3(d0, r);
        if (e <= 1e-12f) {
            t = 0.0f; s = std::clamp(-c / a, 0.0f, 1.0f);
        } else {
            const float b = dot3(d0, d1);
            const float denom = a * e - b * b;
            s = (denom != 0.0f) ? std::clamp((b * f - c * e) / denom, 0.0f, 1.0f) : 0.0f;
            t = (b * s + f) / e;
            if (t < 0.0f) { t = 0.0f; s = std::clamp(-c / a, 0.0f, 1.0f); }
            else if (t > 1.0f) { t = 1.0f; s = std::clamp((b - c) / a, 0.0f, 1.0f); }
        }
    }
    if (s_va) std::memcpy(translate_va(s_va), &s, 4);
    if (t_va) std::memcpy(translate_va(t_va), &t, 4);
    const Vec3 diff = sub3(add3(p0, mul3(d0, s)), add3(p1, mul3(d1, t)));
    const float dist2 = dot3(diff, diff);
    uint32_t bits = 0; std::memcpy(&bits, &dist2, 4);
    ctx->xmm[0].lo = bits;
}

void shim_getWorldBounds(CpuContext* ctx) {
    // sret PxBounds3 { Vec3 minimum, maximum }
    const uint64_t ret_va = win64_arg(ctx, 0);
    const uint64_t tf_va = win64_arg(ctx, 2);
    Vec3 center{0.0f, 0.0f, 0.0f};
    if (tf_va) std::memcpy(&center, translate_va(tf_va + 16), sizeof(Vec3));
    const float ext = 1.0f;
    const float bounds[6] = {center.x - ext, center.y - ext, center.z - ext, center.x + ext, center.y + ext, center.z + ext};
    if (ret_va) std::memcpy(translate_va(ret_va), bounds, sizeof(bounds));
    ctx->rax = ret_va;
}

void shim_intersectOBBOBB(CpuContext* ctx) {
    const Vec3 e0 = read_vec3(ctx, win64_arg(ctx, 0));
    const Vec3 c0 = read_vec3(ctx, win64_arg(ctx, 1));
    const Vec3 e1 = read_vec3(ctx, win64_arg(ctx, 3));
    const Vec3 c1 = read_vec3(ctx, win64_arg(ctx, 4));
    const Vec3 d = sub3(c1, c0);
    const float r0 = std::sqrt(dot3(e0, e0));
    const float r1 = std::sqrt(dot3(e1, e1));
    ctx->rax = (dot3(d, d) <= (r0 + r1) * (r0 + r1)) ? 1ULL : 0ULL;
}

} // namespace

void register_native_physx_shims() {
    register_shim("PhysXFoundation_64.dll", "?PxShortestRotation@physx@@YA?AVPxQuat@1@AEBVPxVec3@1@0@Z", &shim_PxShortestRotation);
    register_shim("PhysXFoundation_64.dll", "?PxTransformFromSegment@physx@@YA?AVPxTransform@1@AEBVPxVec3@1@0PEAM@Z", &shim_PxTransformFromSegment);
    register_shim("PhysXCommon_64.dll", "?distanceSegmentSegmentSquared@Gu@physx@@YAMAEBVPxVec3@2@000PEAM1@Z", &shim_distanceSegmentSegmentSquared);
    register_shim("PhysXCommon_64.dll", "?getWorldBounds@PxGeometryQuery@physx@@SA?AVPxBounds3@2@AEBVPxGeometry@2@AEBVPxTransform@2@M@Z", &shim_getWorldBounds);
    register_shim("PhysXCommon_64.dll", "?intersectOBBOBB@Gu@physx@@YA_NAEBVPxVec3@2@0AEBVPxMat33@2@001_N@Z", &shim_intersectOBBOBB);
}

} // namespace recomp
