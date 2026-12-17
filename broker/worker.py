#!/usr/bin/env python3
"""omp-remote-workers broker. Stdin is the SSH API; --serve runs in its own user unit."""
import asyncio
import base64
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import time
import uuid


STATE = Path.home() / '.local/state/omp-remote'
RUNTIME = Path(os.environ.get('XDG_RUNTIME_DIR', f'/run/user/{os.getuid()}')) / 'omp-remote'
UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
MODEL = re.compile(r'[A-Za-z0-9_][\w.-]*/[A-Za-z0-9_][\w.:/@+-]*', re.ASCII)
LIVE = "('starting','running','idle')"
PUBLIC_WORKER = 'id,cwd,model,status,children,error'
WIRE = 256 * 1024   # Fits a maximally JSON-escaped 32 KiB brief.
FRAME = 1024 * 1024
RPC_TIMEOUT = 45
REPORT_SIZE = 8192
CHILD = re.compile(r'[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*', re.ASCII)
ENTRY = re.compile(r'[A-Za-z0-9_-]{1,64}', re.ASCII)
TRANSCRIPT_BUDGET = 1024 * 1024   # Encoded messages per reply; the client buffer is 2 MiB.
TRANSCRIPT_SCAN = 32 * 1024 * 1024  # Raw session bytes read per target per reply.
TEXT_CAP = 16384


class Refused(Exception):
    """Only fixed, public diagnostic strings may be used here."""


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Refused('Worker storage must be a private directory owned by the remote user.')


def database():
    private_dir(STATE)
    db = sqlite3.connect(STATE / 'workers.sqlite3', timeout=10)
    db.row_factory = sqlite3.Row
    db.executescript('''
        CREATE TABLE IF NOT EXISTS workers (
            id TEXT PRIMARY KEY, owner TEXT NOT NULL, cwd TEXT NOT NULL, model TEXT NOT NULL,
            status TEXT NOT NULL, brief TEXT, error TEXT, children TEXT NOT NULL DEFAULT '[]',
            created REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS worker_owner ON workers(owner, created);
        CREATE TABLE IF NOT EXISTS reports (
            owner TEXT NOT NULL, seq INTEGER NOT NULL, id TEXT NOT NULL, text TEXT NOT NULL,
            PRIMARY KEY(owner, seq)
        ) WITHOUT ROWID;
    ''')
    return db


def field(req, key, size, pattern=None):
    value = req.get(key)
    if (not isinstance(value, str) or not value.strip() or '\x00' in value
            or len(value.encode('utf-8')) > size or pattern and not pattern.fullmatch(value)):
        raise Refused('Invalid ' + key + '.')
    return value


def encode(obj):
    return (json.dumps(obj, ensure_ascii=False, separators=(',', ':')) + '\n').encode()


def worker(db, owner, wid):
    row = db.execute(f'SELECT {PUBLIC_WORKER} FROM workers WHERE owner=? AND id=?', (owner, wid)).fetchone()
    if not row:
        raise Refused('Worker not found in this session.')
    return row


def view(row):
    result = {k: row[k] for k in ('id', 'cwd', 'model', 'status')}
    result['children'] = json.loads(row['children'])
    if row['error']:
        result['error'] = row['error']
    return result


def roster(db, owner, *, active):
    sql = f'SELECT {PUBLIC_WORKER} FROM workers WHERE owner=?'
    if active:
        sql += f' AND status IN {LIVE}'
    return [view(r) for r in db.execute(sql + ' ORDER BY created DESC', (owner,))]


# Never pass model metadata (which can contain auth headers), process output,
# tool calls/results, arbitrary provider diagnostics or reasoning into the spool.
PEM = re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)', re.S)
TOKEN = re.compile(r'(?i)\b(?:sk-(?:[a-z]+-)?[\w-]{12,}|(?:gh[pousr]_|github_pat_|xox[baprs]-|glpat-|ya29\.|AIza|hf_)[\w.-]{12,}|(?:AKIA|ASIA)[A-Z0-9]{16}|eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+)')
ASSIGNMENT = re.compile(r'''(?im)(\b[\w-]{0,96}(?:api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|password|passwd|credential|secret|token|authorization|cookie)[\w-]{0,96}["']?\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\n]+)''')
BEARER = re.compile(r'(?i)\b(Bearer|Basic)\s+[A-Za-z0-9_./+~=-]{6,}')
USERINFO = re.compile(r'(://)[^\s/@:]+:[^\s/@]+@')


def redact(text):
    text = PEM.sub('[private key redacted]', text)
    text = ASSIGNMENT.sub(r'\1[redacted]', text)
    text = BEARER.sub(r'\1 [redacted]', text)
    return TOKEN.sub('[redacted]', USERINFO.sub(r'\1[redacted]@', text))


# Transcripts are for the operator's Agent Hub view. Tool details, images and
# provider signatures stay on the worker host; every string is redacted and clipped.
def clip(text):
    text = redact(text if isinstance(text, str) else '')
    return text if len(text) <= TEXT_CAP else text[:TEXT_CAP] + f'\n… [{len(text) - TEXT_CAP} more characters on the worker host]'


def scrub(value):
    if isinstance(value, str):
        return clip(value)
    if isinstance(value, list):
        return [scrub(v) for v in value]
    if isinstance(value, dict):
        return {k: scrub(v) for k, v in value.items()}
    return value


def block(b):
    kind = b.get('type') if isinstance(b, dict) else None
    if kind == 'text':
        return {'type': 'text', 'text': clip(b.get('text'))}
    if kind == 'thinking':
        return {'type': 'thinking', 'thinking': clip(b.get('thinking'))}
    if kind == 'toolCall' and isinstance(b.get('id'), str) and isinstance(b.get('name'), str):
        args = b.get('arguments')
        return {'type': 'toolCall', 'id': b['id'], 'name': b['name'], 'arguments': scrub(args if isinstance(args, dict) else {})}
    if kind == 'image':
        return {'type': 'text', 'text': '[image kept on the worker host]'}
    return None


KEEP = {
    'user': ('timestamp',),
    'assistant': ('api', 'provider', 'model', 'usage', 'stopReason', 'timestamp'),
    'toolResult': ('toolCallId', 'toolName', 'isError', 'timestamp'),
}


def public_message(message):
    role = message.get('role') if isinstance(message, dict) else None
    if role not in KEEP:
        return None
    content = message.get('content')
    if isinstance(content, str):
        content = [{'type': 'text', 'text': content}]
    if not isinstance(content, list):
        return None
    result = {'role': role, 'content': [b for b in map(block, content) if b]}
    result.update({k: message[k] for k in KEEP[role] if k in message})
    if role == 'assistant' and isinstance(message.get('errorMessage'), str):
        result['errorMessage'] = clip(message['errorMessage'])
    return result


def transcript_path(wid, child):
    base = STATE / 'sessions' / wid
    leads = sorted(p for p in base.glob('*_' + wid + '.jsonl') if p.is_file())
    if not leads:
        return None
    if child is None:
        return leads[-1]
    parts = child.split('.')
    folder = leads[-1].with_suffix('')
    for i in range(1, len(parts)):
        folder = folder / '.'.join(parts[:i])
    return folder / (child + '.jsonl')


def read_transcript(path, cursor, budget):
    """Return messages after cursor. A rewritten file resumes after the last delivered entry."""
    offset, inode, last = cursor['offset'], cursor['inode'], cursor['last']
    messages, size, more = [], 0, False
    try:
        f = path.open('rb')
    except OSError:
        return None
    with f:
        info = os.fstat(f.fileno())
        if inode and (info.st_ino != inode or offset > info.st_size):
            needle = ('"id":"' + last + '"').encode() if last else None
            offset = 0 if not needle else info.st_size
            if needle:
                pos = 0
                for line in f:
                    pos += len(line)
                    if needle in line and line.endswith(b'\n'):
                        offset = pos
                        break
        elif not inode:
            offset = 0
        f.seek(offset)
        scanned = 0
        while True:
            if size >= budget or scanned >= TRANSCRIPT_SCAN:
                more = True
                break
            line = f.readline()
            if not line.endswith(b'\n'):
                break  # EOF or a line still being written.
            offset += len(line)
            scanned += len(line)
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict) or entry.get('type') != 'message':
                continue
            message = public_message(entry.get('message'))
            if message is None:
                continue
            if isinstance(entry.get('id'), str) and ENTRY.fullmatch(entry['id']):
                last = entry['id']
            messages.append(message)
            size += len(encode(message))
    return {'messages': messages, 'more': more, 'cursor': {'offset': offset, 'inode': info.st_ino, 'last': last}}


def transcripts(db, owner, targets):
    if not isinstance(targets, list) or len(targets) > 64:
        raise Refused('transcripts must be a list of at most 64 targets.')
    share = max(64 * 1024, TRANSCRIPT_BUDGET // max(len(targets), 1))
    results = []
    for t in targets:
        if not isinstance(t, dict):
            raise Refused('Invalid transcript target.')
        wid, child, cursor = t.get('id'), t.get('child'), t.get('cursor')
        if (not isinstance(wid, str) or not UUID.fullmatch(wid)
                or child is not None and (not isinstance(child, str) or not CHILD.fullmatch(child))
                or not isinstance(cursor, dict) or type(cursor.get('offset')) is not int or cursor['offset'] < 0
                or type(cursor.get('inode')) is not int or cursor['inode'] < 0
                or cursor.get('last') is not None and (not isinstance(cursor['last'], str) or not ENTRY.fullmatch(cursor['last']))):
            raise Refused('Invalid transcript target.')
        if not db.execute('SELECT 1 FROM workers WHERE owner=? AND id=?', (owner, wid)).fetchone():
            results.append(None)
            continue
        path = transcript_path(wid, child)
        results.append(path and read_transcript(path, {'offset': cursor['offset'], 'inode': cursor['inode'], 'last': cursor.get('last')}, share))
    return results


def append_report(db, owner, wid, text):
    # This INSERT and every subsequent chunk are in the caller's single write
    # transaction. There are no holes or cross-session cursors, even on crash.
    for pos in range(0, len(text), REPORT_SIZE):
        db.execute('''INSERT INTO reports(owner,seq,id,text)
                      SELECT ?,coalesce(max(seq),0)+1,?,? FROM reports WHERE owner=?''',
                   (owner, wid, text[pos:pos + REPORT_SIZE], owner))


def failed(db, owner, wid, reason):
    with db:
        if db.execute(f"UPDATE workers SET status='failed',error=?,brief=NULL,children='[]' WHERE owner=? AND id=? AND status IN {LIVE}",
                      (reason, owner, wid)).rowcount:
            append_report(db, owner, wid, reason)


def unit(wid):
    return 'omp-remote-' + wid + '.service'


def sockpath(wid):
    return str(RUNTIME / wid)


def manage(args, timeout=15, capture=False):
    return subprocess.run(args, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=timeout, check=False)


def reconcile(db, owner=None):
    # Detect even SIGKILL, reboot and failures before Python could open the DB.
    sql = f'SELECT owner,id FROM workers WHERE status IN {LIVE} AND created<?'
    params = [time.time() - 10]  # starting row is committed before systemd-run
    if owner:
        sql += ' AND owner=?'
        params.append(owner)
    rows = db.execute(sql, params).fetchall()
    if not rows:
        return
    units = {unit(row['id']): row for row in rows}
    p = manage(['systemctl', '--user', 'show', '-p', 'Id,ActiveState', '--', *units], capture=True)
    found = set()
    for block in p.stdout.decode().strip().split('\n\n'):
        values = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
        name = values.get('Id')
        if name in units:
            found.add(name)
            if values.get('ActiveState') in ('failed', 'inactive'):
                row = units[name]
                failed(db, row['owner'], row['id'], 'The worker service exited unexpectedly; start a new worker.')
    if found != units.keys():
        raise Refused('Cannot determine worker state from the remote user service manager.')


def start(db, owner, wid, req):
    cwd = field(req, 'cwd', 4096)
    model = field(req, 'model', 256, MODEL)
    brief = field(req, 'brief', 32768)
    if not os.path.isabs(cwd) or not os.path.isdir(cwd):
        raise Refused('cwd must be an existing absolute remote directory.')
    with (STATE / 'lifecycle.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        row = db.execute(f'SELECT owner,{PUBLIC_WORKER} FROM workers WHERE id=?', (wid,)).fetchone()
        if row:
            if row['owner'] != owner:
                raise Refused('Worker ID unavailable.')
            return view(row)  # An SSH retry must not submit the brief twice.
        reconcile(db)
        if db.execute(f'SELECT count(*) FROM workers WHERE status IN {LIVE}').fetchone()[0] >= 16:
            raise Refused('Remote worker limit reached; stop an idle worker first.')
        with db:
            db.execute('''INSERT INTO workers(id,owner,cwd,model,status,brief,created)
                          VALUES(?,?,?,?,'starting',?,?)''', (wid, owner, cwd, model, brief, time.time()))
        reason = 'Cannot start the worker; check the remote systemd user manager and lingering.'
        try:
            p = manage(['systemd-run', '--user', '--quiet', '--collect', '--service-type=exec',
                        '--unit=' + unit(wid), '--expand-environment=no', '--property=UMask=0077',
                        '--property=KillMode=control-group', '--property=TimeoutStopSec=5s',
                        '--property=StandardOutput=null', '--property=StandardError=null', '--',
                        sys.executable, str(Path(__file__).resolve()), '--serve', wid])
            if p.returncode:
                raise Refused(reason)
        except (Refused, OSError, subprocess.TimeoutExpired):
            failed(db, owner, wid, reason)
            raise Refused(reason) from None
        return view(worker(db, owner, wid))


def stop(db, owner, wid):
    with (STATE / 'lifecycle.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        row = worker(db, owner, wid)
        if row['status'] not in ('stopped', 'failed'):
            p = manage(['systemctl', '--user', 'stop', '--', unit(wid)])
            if p.returncode:
                reconcile(db, owner)
                if worker(db, owner, wid)['status'] != 'failed':
                    raise Refused('The remote service manager could not stop the worker.')
            else:
                with db:
                    db.execute("UPDATE workers SET status='stopped',brief=NULL,children='[]' WHERE owner=? AND id=?", (owner, wid))
                Path(sockpath(wid)).unlink(missing_ok=True)
        return view(worker(db, owner, wid))


def control(req):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(RPC_TIMEOUT + 5)
        try:
            s.connect(sockpath(req['id']))
            s.sendall(encode(req))
            with s.makefile('rb') as stream:
                line = stream.readline(FRAME + 1)
        except (ConnectionError, FileNotFoundError, TimeoutError):
            raise Refused('Worker control unavailable; check status before retrying.') from None
    if not line.endswith(b'\n') or len(line) > FRAME:
        raise Refused('Worker control did not return a valid response.')
    return json.loads(line)


def dispatch(req):
    if not isinstance(req, dict):
        raise Refused('Expected a JSON request object.')
    owner = field(req, 'owner', 36, UUID)
    action = req.get('action')
    db = database()
    if action == 'reports':
        after = req.get('after')
        if type(after) is not int or not (0 <= after < 2**63):
            raise Refused('after must be a nonnegative report cursor.')
        reconcile(db, owner)
        rows = db.execute('SELECT seq,id,text FROM reports WHERE owner=? AND seq>? ORDER BY seq LIMIT 20', (owner, after))
        result = {'ok': True, 'reports': [dict(r) for r in rows]}
        if req.get('roster') is True:
            result['workers'] = roster(db, owner, active=True)
        if 'transcripts' in req:
            result['transcripts'] = transcripts(db, owner, req['transcripts'])
        return result
    if action == 'list':
        reconcile(db, owner)
        return {'ok': True, 'workers': roster(db, owner, active=False)}
    wid = field(req, 'id', 36, UUID)
    if action == 'start':
        result = start(db, owner, wid, req)
    elif action == 'stop':
        if 'child' in req:
            raise Refused('A child target requires stop_child; the lead was not stopped.')
        result = stop(db, owner, wid)
    elif action in ('status', 'steer', 'model', 'stop_child'):
        if action == 'stop_child':
            field(req, 'child', 512)
        reconcile(db, owner)
        row = worker(db, owner, wid)
        if row['status'] in ('starting', 'failed', 'stopped'):
            if action != 'status':
                raise Refused('Worker is not ready; check status before sending controls.')
            result = view(row)
        else:
            return control(req)
    else:
        raise Refused('Unknown worker action.')
    return {'ok': True, 'worker': result}


class Service:
    def __init__(self, db, row):
        self.db, self.owner, self.wid = db, row['owner'], row['id']
        self.row = row
        self.proc = None
        self.pending = {}
        self.ready = asyncio.Event()
        self.refresh = asyncio.Event()
        self.child_progress = {}
        self.lock = asyncio.Lock()
        self.clients = 0
        self.reported = False

    def update(self, sql, *args):
        with self.db:
            self.db.execute(f'UPDATE workers SET {sql} WHERE id=? AND status IN {LIVE}', (*args, self.wid))

    def report(self, text):
        with self.db:
            append_report(self.db, self.owner, self.wid, text)

    async def rpc(self, kind, **args):
        ident = uuid.uuid4().hex
        future = asyncio.get_running_loop().create_future()
        self.pending[ident] = future
        try:
            async with asyncio.timeout(RPC_TIMEOUT):
                self.proc.stdin.write(encode({'type': kind, 'id': ident, **args}))
                await self.proc.stdin.drain()
                reply = await future
        except TimeoutError:
            raise Refused('OMP did not acknowledge the request in time; check worker status.') from None
        finally:
            self.pending.pop(ident, None)
        data = reply.get('data')
        # steer_subagent acknowledges with success:true and no data;
        # cancel_subagent can succeed as an RPC without cancelling anyone.
        if (reply.get('command') != kind or reply.get('success') is not True
                or kind == 'steer_subagent' and data is not None
                or kind == 'cancel_subagent' and not (isinstance(data, dict) and data.get('cancelled') is True)):
            reason = {'set_model': 'Exact model unavailable; check the remote model catalog and login.',
                      'steer_subagent': 'The child is not running or refused the steering message.',
                      'cancel_subagent': 'OMP could not confirm the child was stopped; check worker status.',
                      'prompt': 'OMP refused the prompt; inspect the remote session and provider login.'}
            raise Refused(reason.get(kind, 'OMP rejected the worker control request.'))
        return data or {}

    async def frames(self):
        # Negotiate v2: final reports can share a frame with large tool metadata.
        # Only allocate a reassembly buffer for chunked frames and cap it at 64 MiB.
        buf = None
        while True:
            line = await self.proc.stdout.readline()
            if not line:
                raise Refused('OMP RPC exited unexpectedly; check the remote OMP installation and model login.')
            if len(line) > FRAME or not line.endswith(b'\n'):
                raise Refused('OMP RPC sent an invalid frame.')
            obj = json.loads(line)
            if obj['type'] == 'rpc_chunk':
                if buf is None:
                    key, count, size = obj['chunkId'], obj['count'], obj['byteLength']
                    if not (0 < size <= 64 * FRAME and 0 < count <= size):
                        raise Refused('OMP RPC exceeded its transport limits.')
                    buf, index = bytearray(), 0
                if (obj['chunkId'], obj['count'], obj['byteLength'], obj['index']) != (key, count, size, index):
                    raise Refused('OMP RPC chunk sequence was interrupted.')
                buf.extend(base64.b64decode(obj['data'], validate=True))
                index += 1
                if len(buf) > size or (index == count and len(buf) != size):
                    raise Refused('OMP RPC chunk size mismatch.')
                if index != count:
                    continue
                obj = json.loads(buf)
                buf = None
            elif buf is not None:
                raise Refused('OMP RPC chunk sequence was interrupted.')
            self.receive(obj)

    def receive(self, obj):
        kind = obj['type']
        if kind == 'ready':
            self.versions = obj.get('supportedProtocolVersions', [1])
            self.ready.set()
        elif kind == 'response':
            future = self.pending.get(obj.get('id'))
            if future is not None and not future.done():
                future.set_result(obj)
            elif obj.get('command') == 'prompt' and obj.get('success') is False:
                self.report('OMP could not complete the submitted prompt.')
        elif kind == 'agent_start':
            self.reported = False
            self.update("status='running',error=NULL")
        elif kind == 'message_end':
            message = obj.get('message', {})
            if message.get('role') == 'assistant' and message.get('stopReason') not in ('toolUse', 'error', 'aborted'):
                parts = [p['text'] for p in message.get('content', ()) if isinstance(p, dict)
                         and p.get('type') == 'text' and isinstance(p.get('text'), str)]
                text = '\n'.join(parts).strip()
                if text:
                    self.report(redact(text))
                    self.reported = True
            elif message.get('role') == 'assistant' and message.get('stopReason') == 'error':
                # Background wake-ups need not have an associated prompt_result.
                self.report('OMP reported a model error; inspect the remote session for details.')
                self.reported = True
        elif kind == 'prompt_result' and obj.get('status') in ('error', 'aborted'):
            err = obj.get('error') or {}
            status = err.get('httpStatus')
            text = ('Worker prompt was aborted.' if obj['status'] == 'aborted' else
                    f'Worker model request failed (HTTP {status}); check remote provider access.'
                    if type(status) is int and 100 <= status <= 599 else
                    'Worker prompt failed; check the remote model and provider login.')
            self.report(text)
            self.reported = True
            self.update('error=?', text)
        elif kind == 'session_settled':
            self.update("status='idle'")
            if not self.reported:
                self.report('Worker finished without a public text response.')
            self.reported = True
            self.refresh.set()
        elif kind == 'subagent_lifecycle':
            self.child_progress.pop(obj['payload']['id'], None)
            self.refresh.set()
        elif kind == 'subagent_progress':
            # The initial lifecycle frame can precede model selection. Refresh
            # only on roster changes, not on streamed text or tool progress.
            progress = obj['payload']['progress']
            ident = progress['id']
            state = (progress['status'], progress.get('resolvedModel'))
            if self.child_progress.get(ident) != state:
                self.child_progress[ident] = state
                self.refresh.set()
        elif kind == 'rpc_frame_error':
            self.report('OMP could not deliver an oversized event; inspect the remote session.')

    async def children(self):
        data = await self.rpc('get_subagents')
        rows = []
        for child in data['subagents']:
            # This is the fully qualified registry/RPC address, not a leaf name.
            row = {'id': child['id'], 'status': child['status']}
            model = (child.get('progress') or {}).get('resolvedModel')
            if isinstance(model, str) and MODEL.fullmatch(model):
                row['model'] = model
            rows.append(row)
        self.update('children=?', json.dumps(rows, separators=(',', ':')))

    async def refresh_loop(self):
        while True:
            await self.refresh.wait()
            async with self.lock:
                self.refresh.clear()
                try:
                    await self.children()
                except Refused:
                    # A roster failure is not a reason to kill the live OMP.
                    # Explicit status requests retry against the live registry.
                    pass

    async def confirm_model(self, model, switch):
        if switch:
            provider, ident = model.split('/', 1)
            await self.rpc('set_model', provider=provider, modelId=ident)
        state = await self.rpc('get_state')
        actual = state.get('model') or {}
        if (actual.get('provider'), actual.get('id')) != tuple(model.split('/', 1)):
            raise Refused('OMP did not select the exact requested model; no prompt was sent.')
        self.update('model=?', model)

    async def client(self, reader, writer):
        self.clients += 1
        try:
            if self.clients > 8:
                raise Refused('Worker control is busy; retry later.')
            async with asyncio.timeout(5):
                req = json.loads(await reader.readline())
            if req.get('owner') != self.owner or req.get('id') != self.wid:
                raise Refused('Worker not found in this session.')
            async with asyncio.timeout(RPC_TIMEOUT), self.lock:
                action = req['action']
                if action == 'model':
                    await self.confirm_model(field(req, 'model', 256, MODEL), switch=True)
                elif action == 'steer':
                    msg = field(req, 'message', 32768)
                    if 'child' in req:
                        await self.rpc('steer_subagent', subagentId=field(req, 'child', 512), message=msg)
                    else:
                        await self.rpc('prompt', message=msg, streamingBehavior='steer')
                elif action == 'stop_child':
                    await self.rpc('cancel_subagent', subagentId=field(req, 'child', 512))
                    await self.children()
                elif action == 'status':
                    await self.children()
                    state = await self.rpc('get_state')
                    actual = state.get('model') or {}
                    name = str(actual.get('provider')) + '/' + str(actual.get('id'))
                    if MODEL.fullmatch(name):
                        self.update('model=?', name)
                else:
                    raise Refused('Unknown worker control action.')
                res = {'ok': True, 'worker': view(worker(self.db, self.owner, self.wid))}
        except Refused as e:
            res = {'ok': False, 'error': str(e)}
        except Exception:
            res = {'ok': False, 'error': 'Worker control failed; check worker status.'}
        finally:
            self.clients -= 1
        try:
            writer.write(encode(res))
            await asyncio.wait_for(writer.drain(), 5)
        except (OSError, TimeoutError):
            pass
        finally:
            writer.close()

    async def setup(self):
        await asyncio.wait_for(self.ready.wait(), RPC_TIMEOUT)
        if 2 in self.versions:
            await self.rpc('negotiate_protocol', protocolVersion=2)
        await self.rpc('set_event_filter', events=['agent_start', 'message_end'])
        await self.rpc('set_subagent_subscription', level='progress')
        await self.confirm_model(self.row['model'], switch=False)
        async with await asyncio.start_unix_server(self.client, path=sockpath(self.wid), limit=WIRE, backlog=8):
            self.update("status='running',brief=NULL")
            data = await self.rpc('prompt', message=self.row['brief'])
            if data.get('agentInvoked') is False:
                self.update("status='idle'")
                self.report('OMP handled the brief locally without invoking a model.')
            self.row = None
            await self.refresh_loop()

    async def run(self):
        private_dir(RUNTIME)
        cwd = self.row['cwd']
        env = os.environ.copy()
        env['PATH'] = str(Path.home() / '.local/bin') + ':' + env.get('PATH', os.defpath)
        env['PWD'] = cwd
        exe = shutil.which('omp', path=env['PATH'])
        if not exe:
            raise Refused('OMP executable not found on the remote user service PATH.')
        private_dir(STATE / 'sessions' / self.wid)
        self.proc = await asyncio.create_subprocess_exec(
            exe, '--mode', 'rpc', '--no-ui', '--allow-home', '--cwd', cwd,
            '--session-dir', str(STATE / 'sessions' / self.wid), '--session-id', self.wid,
            '--model', self.row['model'], cwd=cwd, env=env,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, limit=FRAME)
        tasks = [asyncio.create_task(self.frames()), asyncio.create_task(self.setup())]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self.proc.stdin.close()
            Path(sockpath(self.wid)).unlink(missing_ok=True)
            # Let systemd tear down the whole cgroup, including stuck descendants.


def serve(wid):
    db = database()
    row = db.execute("SELECT * FROM workers WHERE id=? AND status='starting'", (wid,)).fetchone()
    if not row:
        return 1
    try:
        asyncio.run(Service(db, row).run())
    except Exception as e:
        reason = str(e) if isinstance(e, Refused) else 'Worker RPC startup or transport failed; check the remote OMP installation and cwd.'
        failed(db, row['owner'], wid, reason)
    return 1


def main():
    os.umask(0o077)
    if len(sys.argv) == 3 and sys.argv[1] == '--serve' and UUID.fullmatch(sys.argv[2]):
        return serve(sys.argv[2])
    try:
        raw = sys.stdin.buffer.read(WIRE + 1)
        if len(raw) > WIRE:
            raise Refused('Worker request is too large.')
        result = dispatch(json.loads(raw))
    except Refused as e:
        result = {'ok': False, 'error': str(e)}
    except (ValueError, UnicodeError, RecursionError):
        result = {'ok': False, 'error': 'Invalid JSON worker request.'}
    except Exception:
        result = {'ok': False, 'error': 'Remote worker operation failed; check user service manager and private storage.'}
    sys.stdout.buffer.write(encode(result))
    return 0


if __name__ == '__main__':
    sys.exit(main())
