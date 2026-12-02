//! The things a forked child has to put right before it is confined, because
//! `fork` copies them from a parent that had other work.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;

pub fn keepOnlyDescriptors(keep: []const i32) void {
    std.debug.assert(keep.len > 0 and keep.len <= 16);
    var sorted: [16]i32 = undefined;
    @memcpy(sorted[0..keep.len], keep);
    const held = sorted[0..keep.len];
    std.mem.sort(i32, held, {}, std.sort.asc(i32));

    const all: u32 = std.math.maxInt(u32);
    if (held[0] > 0) _ = linux.syscall3(.close_range, 0, @intCast(held[0] - 1), 0);
    for (held[1..], held[0 .. held.len - 1]) |high, low| {
        if (high > low + 1) {
            _ = linux.syscall3(.close_range, @intCast(low + 1), @intCast(high - 1), 0);
        }
    }
    _ = linux.syscall3(.close_range, @intCast(held[held.len - 1] + 1), all, 0);
}

pub const ScrubError = error{EnvironmentBlockNotFound};

/// Takes the environment a fork inherited out of memory. `/proc/<pid>/environ`
/// hands a reader the bytes between `env_start` and `env_end`, so a process that
/// drops names from its own map leaves every value of them readable there.
pub fn scrubEnvironment() ScrubError!void {
    const block = try environBlock();
    const bytes: [*]u8 = @ptrFromInt(block.start);
    @memset(bytes[0 .. block.end - block.start], 0);
}

const Block = struct { start: usize, end: usize };

/// `env_start` and `env_end` are fields 50 and 51 of `/proc/self/stat`. Field 2
/// is a name in brackets which can hold a bracket or a space of its own, so the
/// count starts after the last bracket of the line.
fn environBlock() ScrubError!Block {
    var room: [2048]u8 = undefined;
    const line = readSelfStat(&room) orelse return error.EnvironmentBlockNotFound;
    const name_end = std.mem.lastIndexOfScalar(u8, line, ')') orelse return error.EnvironmentBlockNotFound;

    var start: ?usize = null;
    var number: usize = 3;
    var fields = std.mem.tokenizeAny(u8, line[name_end + 1 ..], " \n");
    while (fields.next()) |field| : (number += 1) {
        if (number == 50) {
            start = std.fmt.parseInt(usize, field, 10) catch return error.EnvironmentBlockNotFound;
        } else if (number == 51) {
            const from = start orelse return error.EnvironmentBlockNotFound;
            const to = std.fmt.parseInt(usize, field, 10) catch return error.EnvironmentBlockNotFound;
            if (to <= from) return error.EnvironmentBlockNotFound;
            return .{ .start = from, .end = to };
        }
    }
    return error.EnvironmentBlockNotFound;
}

/// No allocator and no `std.Io`, because this runs in a forked child.
fn readSelfStat(into: []u8) ?[]const u8 {
    const fd_rc = linux.open("/proc/self/stat", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);

    var filled: usize = 0;
    while (filled < into.len) {
        const rc = linux.read(fd, into.ptr + filled, into.len - filled);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) break;
                filled += rc;
            },
            .INTR => {},
            else => return null,
        }
    }
    if (filled == 0) return null;
    return into[0..filled];
}

const last_reset_signal: u32 = 31;

pub fn resetSignalState() void {
    // Every type here comes from std.os.linux. Its sigset_t has the size the
    // kernel expects.
    const to_default = linux.Sigaction{
        .handler = .{ .handler = linux.SIG.DFL },
        .mask = std.mem.zeroes(linux.sigset_t),
        .flags = 0,
    };
    var number: u32 = 1;
    while (number <= last_reset_signal) : (number += 1) {
        const sig: linux.SIG = @fromBackingInt(@intCast(number));
        if (sig == .KILL or sig == .STOP) continue;
        _ = linux.sigaction(sig, &to_default, null);
    }

    const empty = std.mem.zeroes(linux.sigset_t);
    _ = linux.sigprocmask(linux.SIG.SETMASK, &empty, null);
}

test "a caught signal is back at its default after the reset" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const ignore = linux.Sigaction{
        .handler = .{ .handler = linux.SIG.IGN },
        .mask = std.mem.zeroes(linux.sigset_t),
        .flags = 0,
    };
    _ = linux.sigaction(.USR1, &ignore, null);
    resetSignalState();

    var current: linux.Sigaction = undefined;
    _ = linux.sigaction(.USR1, null, &current);
    try std.testing.expect(current.handler.handler == linux.SIG.DFL);
}

const HeldChild = struct {
    pid: linux.pid_t,
    stop_fd: i32,

    fn release(self: HeldChild) void {
        _ = linux.close(self.stop_fd);
        var status: i32 = 0;
        _ = linux.waitpid(self.pid, &status, 0);
    }
};

/// A child that scrubs or does not, says it is ready, then waits for the pipe
/// to close. The parent reads its `/proc` entry while it waits.
fn heldChild(scrub: bool) !HeldChild {
    var ready: [2]i32 = undefined;
    var stop: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&ready, .{})) != .SUCCESS) return error.PipeFailed;
    if (linux.errno(linux.pipe2(&stop, .{})) != .SUCCESS) return error.PipeFailed;

    const rc = linux.fork();
    if (linux.errno(rc) != .SUCCESS) return error.ForkFailed;
    if (rc == 0) {
        _ = linux.close(ready[0]);
        _ = linux.close(stop[1]);
        if (scrub) scrubEnvironment() catch linux.exit(2);
        const said = [_]u8{1};
        _ = linux.write(ready[1], &said, said.len);
        var sink: [1]u8 = undefined;
        _ = linux.read(stop[0], &sink, sink.len);
        linux.exit(0);
    }

    _ = linux.close(ready[1]);
    _ = linux.close(stop[0]);
    var sink: [1]u8 = undefined;
    const read_rc = linux.read(ready[0], &sink, sink.len);
    _ = linux.close(ready[0]);
    if (linux.errno(read_rc) != .SUCCESS or read_rc != 1) return error.ChildDidNotStart;
    return .{ .pid = @intCast(rc), .stop_fd = stop[1] };
}

fn readEnvironOf(pid: linux.pid_t, into: []u8) ?[]const u8 {
    var name: [64]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&name, "/proc/{d}/environ", .{pid}, 0) catch return null;
    const fd_rc = linux.open(path.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);

    var filled: usize = 0;
    while (filled < into.len) {
        const rc = linux.read(fd, into.ptr + filled, into.len - filled);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) break;
                filled += rc;
            },
            .INTR => {},
            else => return null,
        }
    }
    return into[0..filled];
}

test "the environment a fork inherited is gone from its own proc entry" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const room = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(room);

    // One child at a time. A later fork inherits the pipe that releases an
    // earlier one, and that child then never sees its own end close.
    var kept_length: usize = 0;
    {
        const kept = try heldChild(false);
        defer kept.release();
        const bytes = readEnvironOf(kept.pid, room) orelse return error.SkipZigTest;
        // A child that scrubbed nothing proves the entry answers at all.
        try std.testing.expect(bytes.len > 0);
        try std.testing.expect(std.mem.indexOfScalar(u8, bytes, '=') != null);
        kept_length = bytes.len;
    }
    {
        const gone = try heldChild(true);
        defer gone.release();
        const bytes = readEnvironOf(gone.pid, room) orelse return error.SkipZigTest;
        // The same region, and nothing left in it.
        try std.testing.expectEqual(kept_length, bytes.len);
        for (bytes) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
    }
}
