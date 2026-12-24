import { fromBase64, toBase64, utf8 } from "../crypto/bytes.js";
import { createKmsProvider } from "./aws-kms/index.js";
import type { KmsOp } from "./aws-kms/sign.js";
import type { KekProvider } from "./types.js";

/**
 * An in-memory AWS KMS that answers KMS's JSON API as a `fetch` function, so
 * the real provider (signing, error classification, retries) runs against
 * it: `registerProvider("aws-kms", fakeKmsProvider(createFakeKms()))`. It
 * ships through `./test`, so it is plain runtime code with no Convex import.
 *
 * What it models: keys by ARN with aliases resolved; AES-GCM blobs bound to
 * their key and encryption context (contexts compared order-insensitively and
 * case-sensitively, as KMS does); `IncorrectKeyException` when a pinned key
 * didn't wrap the blob; disabled keys and keys pending deletion; a request
 * signed for one region not finding another region's key; and the refusals
 * the options switch on. It checks a request is SigV4-shaped for `kms`, not
 * its signature. Its replies take the shapes and texts KMS sent live
 * (2026-12-24, `test/fixtures/kms`): every error an HTTP 400 (5xx aside),
 * `AccessDeniedException` with `Message` ending in a console link, the
 * others with `message`, and `KeyOrigin` and key material ids beside the
 * fields the provider reads.
 */

export type FakeKmsOptions = {
  /** Key ARNs that exist from the start (`createKey` adds more). */
  keys?: string[];
  /** Operations refused with `AccessDeniedException`, as a missing allow would. */
  accessDenied?: Partial<Record<KmsOp, true>>;
  /** Operations whose first call is refused with `ThrottlingException`. */
  throttleOnce?: KmsOp[];
  /** Keys that are disabled from the start. */
  disabledKeys?: string[];
  /**
   * An IAM policy naming the alias ARN as `Resource`: it covers the alias,
   * not the key, so every operation is refused as the key's `Resource`.
   */
  aliasPolicy?: boolean;
  /**
   * Fields DescribeKey answers with in place of the key's own: a key of
   * another usage or spec, or a state the fake doesn't model (e.g.
   * `PendingImport`).
   */
  describeKey?: { KeyState?: string; KeyUsage?: string; KeySpec?: string };
};

/** One request the fake received, refused or not. */
export type FakeKmsCall = {
  op: string;
  /** `KeyId`, else `DestinationKeyId`, as the request named it. */
  keyId?: string;
  /** `EncryptionContext`, else `DestinationEncryptionContext`. */
  context?: Record<string, string>;
};

export type FakeKms = {
  /** KMS's JSON API: hand it to the provider (or serve it over HTTP). */
  fetch: typeof fetch;
  /** Every request, in order. */
  readonly calls: FakeKmsCall[];
  /** Adds a key (a new ARN in `us-east-1`, account 111122223333, when none is given). */
  createKey(arn?: string): string;
  /** Points `alias/<name>` (or `<name>` given with the prefix) at a key. */
  createAlias(alias: string, keyArn: string): void;
  disableKey(arn: string): void;
  enableKey(arn: string): void;
  scheduleKeyDeletion(arn: string): void;
};

const ACCOUNT = "111122223333";
const KEY_ARN = /^arn:aws:kms:([a-z0-9-]+):(\d{12}):key\/([A-Za-z0-9-]+)$/;
const ALIAS_ARN = /^arn:aws:kms:([a-z0-9-]+):(\d{12}):(alias\/.+)$/;
/** The key material id the fake answers with for every key. */
const KEY_MATERIAL_ID = "0".repeat(64);
const SCOPE =
  /^AWS4-HMAC-SHA256 Credential=[^/\s]+\/\d{8}\/([a-z0-9-]+)\/([a-z0-9-]+)\/aws4_request, ?SignedHeaders=[a-z0-9;-]+, ?Signature=[0-9a-f]{64}$/;

type KeyState = "Enabled" | "Disabled" | "PendingDeletion";
type FakeKey = { arn: string; state: KeyState; material?: Promise<CryptoKey> };

/** A KMS error reply. */
class KmsReply extends Error {
  constructor(
    readonly type: string,
    message: string,
    readonly status = 400,
  ) {
    super(message);
  }
}

const reply = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/x-amz-json-1.1" },
  });

/** A context as compared: entries sorted by key (code-unit order, so case-sensitive). */
function canonical(context: Record<string, string> | undefined): string {
  const entries = Object.entries(context ?? {}).sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0,
  );
  return JSON.stringify(entries);
}

function contextOf(
  body: Record<string, unknown>,
  field: string,
): Record<string, string> | undefined {
  const c = body[field];
  if (c === undefined) return undefined;
  if (
    typeof c !== "object" ||
    c === null ||
    Array.isArray(c) ||
    !Object.values(c).every((v) => typeof v === "string")
  ) {
    throw new KmsReply(
      "ValidationException",
      `${field} must be a map of strings`,
    );
  }
  return c as Record<string, string>;
}

function blobField(body: Record<string, unknown>, field: string): Uint8Array {
  const v = body[field];
  if (typeof v !== "string") {
    throw new KmsReply(
      "ValidationException",
      `1 validation error detected: Value null at '${field}' failed to satisfy constraint: Member must not be null`,
    );
  }
  try {
    return fromBase64(v);
  } catch {
    throw new KmsReply("ValidationException", `${field} is not base64`);
  }
}

function stringField(body: Record<string, unknown>, field: string): string {
  const v = body[field];
  if (typeof v !== "string" || v === "") {
    throw new KmsReply(
      "ValidationException",
      `1 validation error detected: Value null at '${field}' failed to satisfy constraint: Member must not be null`,
    );
  }
  return v;
}

/** `[1][arn length, u16 BE][arn][nonce 12][AES-GCM ciphertext and tag]`. */
function packBlob(arn: string, nonce: Uint8Array, ct: Uint8Array): Uint8Array {
  const a = utf8(arn);
  const out = new Uint8Array(3 + a.length + nonce.length + ct.length);
  out[0] = 1;
  out[1] = a.length >> 8;
  out[2] = a.length & 255;
  out.set(a, 3);
  out.set(nonce, 3 + a.length);
  out.set(ct, 3 + a.length + nonce.length);
  return out;
}

function unpackBlob(blob: Uint8Array): {
  arn: string;
  nonce: Uint8Array<ArrayBuffer>;
  ct: Uint8Array<ArrayBuffer>;
} {
  const bad = () => new KmsReply("InvalidCiphertextException", "", 400);
  if (blob.length < 3 || blob[0] !== 1) throw bad();
  const n = ((blob[1] as number) << 8) | (blob[2] as number);
  if (blob.length < 3 + n + 12 + 16) throw bad();
  const arn = new TextDecoder().decode(blob.slice(3, 3 + n));
  if (!KEY_ARN.test(arn)) throw bad();
  return {
    arn,
    nonce: blob.slice(3 + n, 3 + n + 12),
    ct: blob.slice(3 + n + 12),
  };
}

export function createFakeKms(options: FakeKmsOptions = {}): FakeKms {
  const keys = new Map<string, FakeKey>();
  const aliases = new Map<string, string>();
  const calls: FakeKmsCall[] = [];
  const throttle = new Set<string>(options.throttleOnce ?? []);

  const createKey = (arn?: string): string => {
    const a =
      arn ?? `arn:aws:kms:us-east-1:${ACCOUNT}:key/${crypto.randomUUID()}`;
    if (!KEY_ARN.test(a)) throw new Error(`not a key ARN: ${a}`);
    if (!keys.has(a)) keys.set(a, { arn: a, state: "Enabled" });
    return a;
  };
  const keyOf = (arn: string): FakeKey => {
    const k = keys.get(arn);
    if (!k) throw new Error(`no fake key ${arn}`);
    return k;
  };
  for (const k of options.keys ?? []) createKey(k);
  for (const k of options.disabledKeys ?? []) {
    createKey(k);
    keyOf(k).state = "Disabled";
  }

  const material = (k: FakeKey): Promise<CryptoKey> => {
    k.material ??= crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    ) as Promise<CryptoKey>;
    return k.material;
  };

  /** A `KeyId` (key ARN, key id, alias name or alias ARN) as a key ARN in `region`. */
  const resolve = (keyId: string, region: string): string => {
    const notFound = () =>
      new KmsReply("NotFoundException", `Key '${keyId}' does not exist`);
    let arn: string | undefined;
    const k = KEY_ARN.exec(keyId);
    const al = ALIAS_ARN.exec(keyId);
    if (k) {
      // KMS names the ARN's own region, not the endpoint's.
      if (k[1] !== region) {
        throw new KmsReply("NotFoundException", `Invalid arn ${k[1]}`);
      }
      arn = keyId;
    } else if (al) {
      if (al[1] !== region) {
        throw new KmsReply("NotFoundException", `Invalid arn ${al[1]}`);
      }
      arn = aliases.get(al[3] as string);
    } else if (keyId.startsWith("alias/")) {
      arn = aliases.get(keyId);
    } else {
      arn = [...keys.keys()].find(
        (a) => a.endsWith(`:key/${keyId}`) && KEY_ARN.exec(a)?.[1] === region,
      );
    }
    if (arn === undefined || !keys.has(arn)) throw notFound();
    if (KEY_ARN.exec(arn)?.[1] !== region) throw notFound();
    return arn;
  };

  /** A key usable for cryptography: enabled. */
  const usable = (arn: string): FakeKey => {
    const k = keyOf(arn);
    if (k.state === "Disabled") {
      throw new KmsReply("DisabledException", `${arn} is disabled.`);
    }
    if (k.state === "PendingDeletion") {
      throw new KmsReply(
        "KMSInvalidStateException",
        `${arn} is pending deletion.`,
      );
    }
    return k;
  };

  let denials = 0;
  /** KMS's refusal, as sent live: an HTTP 400 ending in a console link. */
  const denied = (action: string, resource: string) => {
    denials += 1;
    const id = `fakeauthorizationid${String(denials).padStart(6, "0")}`;
    const region = KEY_ARN.exec(resource)?.[1] ?? "us-east-1";
    return new KmsReply(
      "AccessDeniedException",
      `User: arn:aws:iam::${ACCOUNT}:user/fake-kms is not authorized to perform: kms:${action} on resource: ${resource} because no identity-based policy allows the kms:${action} action. Go to https://${region}.console.aws.amazon.com/iam/home?region=${region}#/authorization-details/${id} for complete details, or call the GetRequestAuthorizationDetails API with the following authorization id: ${id}`,
    );
  };

  const seal = async (
    arn: string,
    plaintext: Uint8Array<ArrayBuffer>,
    context: Record<string, string> | undefined,
  ): Promise<string> => {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          additionalData: utf8(canonical(context)),
        },
        await material(keyOf(arn)),
        plaintext,
      ),
    );
    return toBase64(packBlob(arn, nonce, ct));
  };

  /** The blob's plaintext and key; `pinned` (resolved) must be its key. */
  const open = async (
    blob: Uint8Array,
    context: Record<string, string> | undefined,
    pinned: string | undefined,
  ): Promise<{ arn: string; plaintext: Uint8Array }> => {
    const { arn, nonce, ct } = unpackBlob(blob);
    if (pinned !== undefined && pinned !== arn) {
      throw new KmsReply(
        "IncorrectKeyException",
        "The key ID in the request does not identify a CMK that can perform this operation.",
      );
    }
    if (!keys.has(arn)) {
      throw new KmsReply("NotFoundException", `Key '${arn}' does not exist`);
    }
    const k = usable(arn);
    try {
      const pt = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          additionalData: utf8(canonical(context)),
        },
        await material(k),
        ct,
      );
      return { arn, plaintext: new Uint8Array(pt) };
    } catch {
      throw new KmsReply("InvalidCiphertextException", "");
    }
  };

  /** A new data key: generated by WebCrypto, never by `getRandomValues`. */
  const dataKey = async (bits: number): Promise<Uint8Array<ArrayBuffer>> => {
    const k = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: bits },
      true,
      ["encrypt"],
    );
    return new Uint8Array(await crypto.subtle.exportKey("raw", k as CryptoKey));
  };

  /** The key the policy checks run against, when the request's key resolves. */
  const resourceOf = (keyId: string | undefined, region: string): string => {
    if (keyId === undefined) return "*";
    try {
      return resolve(keyId, region);
    } catch {
      return keyId;
    }
  };

  const handle = async (
    op: string,
    body: Record<string, unknown>,
    region: string,
  ): Promise<unknown> => {
    switch (op) {
      case "GenerateDataKey": {
        const arn = resolve(stringField(body, "KeyId"), region);
        const spec = body.KeySpec;
        const n = body.NumberOfBytes;
        if ((spec === undefined) === (n === undefined)) {
          throw new KmsReply(
            "ValidationException",
            "Please specify either number of bytes or key spec.",
          );
        }
        const bits =
          spec === "AES_256" || n === 32
            ? 256
            : spec === "AES_128" || n === 16
              ? 128
              : 0;
        if (bits === 0) {
          throw new KmsReply(
            "ValidationException",
            "the fake KMS makes AES_128 and AES_256 data keys only",
          );
        }
        usable(arn);
        const plaintext = await dataKey(bits);
        return {
          CiphertextBlob: await seal(
            arn,
            plaintext,
            contextOf(body, "EncryptionContext"),
          ),
          KeyId: arn,
          KeyMaterialId: KEY_MATERIAL_ID,
          KeyOrigin: "AWS_KMS",
          Plaintext: toBase64(plaintext),
        };
      }
      case "Encrypt": {
        const arn = resolve(stringField(body, "KeyId"), region);
        const plaintext = blobField(body, "Plaintext");
        if (plaintext.length === 0 || plaintext.length > 4096) {
          throw new KmsReply(
            "ValidationException",
            "Plaintext must be 1 to 4096 bytes",
          );
        }
        usable(arn);
        return {
          CiphertextBlob: await seal(
            arn,
            plaintext as Uint8Array<ArrayBuffer>,
            contextOf(body, "EncryptionContext"),
          ),
          EncryptionAlgorithm: "SYMMETRIC_DEFAULT",
          KeyId: arn,
        };
      }
      case "Decrypt": {
        const blob = blobField(body, "CiphertextBlob");
        const pinned =
          typeof body.KeyId === "string"
            ? resolve(body.KeyId, region)
            : undefined;
        const { arn, plaintext } = await open(
          blob,
          contextOf(body, "EncryptionContext"),
          pinned,
        );
        return {
          EncryptionAlgorithm: "SYMMETRIC_DEFAULT",
          KeyId: arn,
          KeyMaterialId: KEY_MATERIAL_ID,
          KeyOrigin: "AWS_KMS",
          Plaintext: toBase64(plaintext),
        };
      }
      case "ReEncrypt": {
        const blob = blobField(body, "CiphertextBlob");
        const dest = resolve(stringField(body, "DestinationKeyId"), region);
        const pinned =
          typeof body.SourceKeyId === "string"
            ? resolve(body.SourceKeyId, region)
            : undefined;
        const { arn, plaintext } = await open(
          blob,
          contextOf(body, "SourceEncryptionContext"),
          pinned,
        );
        usable(dest);
        return {
          CiphertextBlob: await seal(
            dest,
            plaintext as Uint8Array<ArrayBuffer>,
            contextOf(body, "DestinationEncryptionContext"),
          ),
          DestinationEncryptionAlgorithm: "SYMMETRIC_DEFAULT",
          DestinationKeyMaterialId: KEY_MATERIAL_ID,
          DestinationKeyOrigin: "AWS_KMS",
          KeyId: dest,
          SourceEncryptionAlgorithm: "SYMMETRIC_DEFAULT",
          SourceKeyId: arn,
          SourceKeyMaterialId: KEY_MATERIAL_ID,
          SourceKeyOrigin: "AWS_KMS",
        };
      }
      case "DescribeKey": {
        const arn = resolve(stringField(body, "KeyId"), region);
        const k = keyOf(arn);
        const m = KEY_ARN.exec(arn) as RegExpExecArray;
        return {
          KeyMetadata: {
            AWSAccountId: m[2],
            Arn: arn,
            // Fractional epoch seconds, as KMS sends it.
            CreationDate: 1766448000.123,
            CurrentKeyMaterialId: KEY_MATERIAL_ID,
            CustomerMasterKeySpec: "SYMMETRIC_DEFAULT",
            Description: "",
            Enabled: k.state === "Enabled",
            EncryptionAlgorithms: ["SYMMETRIC_DEFAULT"],
            KeyId: m[3],
            KeyManager: "CUSTOMER",
            KeySpec: "SYMMETRIC_DEFAULT",
            KeyState: k.state,
            KeyUsage: "ENCRYPT_DECRYPT",
            MultiRegion: (m[3] as string).startsWith("mrk-"),
            Origin: "AWS_KMS",
            ...options.describeKey,
          },
        };
      }
      default:
        throw new KmsReply("UnknownOperationException", "");
    }
  };

  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    const target = req.headers.get("x-amz-target") ?? "";
    const op = target.startsWith("TrentService.")
      ? target.slice("TrentService.".length)
      : "";
    let body: Record<string, unknown> = {};
    try {
      const parsed: unknown = JSON.parse(await req.text());
      if (typeof parsed === "object" && parsed !== null) {
        body = parsed as Record<string, unknown>;
      }
    } catch {
      return reply(400, {
        __type: "SerializationException",
        Message: "the body is not JSON",
      });
    }
    const keyId =
      typeof body.KeyId === "string"
        ? body.KeyId
        : typeof body.DestinationKeyId === "string"
          ? body.DestinationKeyId
          : undefined;
    const ctx = body.EncryptionContext ?? body.DestinationEncryptionContext;
    calls.push({
      op,
      ...(keyId === undefined ? {} : { keyId }),
      ...(typeof ctx === "object" && ctx !== null
        ? { context: { ...(ctx as Record<string, string>) } }
        : {}),
    });

    try {
      const auth = req.headers.get("authorization");
      if (auth === null) {
        throw new KmsReply(
          "MissingAuthenticationTokenException",
          "Missing Authentication Token",
        );
      }
      const scope = SCOPE.exec(auth);
      if (scope?.[2] !== "kms") {
        throw new KmsReply(
          "InvalidSignatureException",
          "Credential should be scoped to correct service: 'kms'.",
        );
      }
      const region = scope[1] as string;
      if (throttle.delete(op)) {
        throw new KmsReply("ThrottlingException", "Rate exceeded");
      }
      const action = op === "ReEncrypt" ? "ReEncryptFrom" : op;
      if (options.accessDenied?.[op as KmsOp]) {
        throw denied(action, resourceOf(keyId, region));
      }
      if (options.aliasPolicy) {
        throw denied(action, resourceOf(keyId, region));
      }
      return reply(200, await handle(op, body, region));
    } catch (e) {
      if (!(e instanceof KmsReply)) throw e;
      // Access denials carry `Message`, KMS's own errors `message`, as
      // recorded live (2026-12-24).
      const field = e.type === "AccessDeniedException" ? "Message" : "message";
      return reply(e.status, {
        __type: e.type,
        ...(e.message === "" ? {} : { [field]: e.message }),
      });
    }
  }) as typeof globalThis.fetch;

  return {
    fetch,
    calls,
    createKey,
    createAlias(alias, keyArn) {
      keyOf(keyArn);
      aliases.set(
        alias.startsWith("alias/") ? alias : `alias/${alias}`,
        keyArn,
      );
    },
    disableKey(arn) {
      keyOf(arn).state = "Disabled";
    },
    enableKey(arn) {
      keyOf(arn).state = "Enabled";
    },
    scheduleKeyDeletion(arn) {
      keyOf(arn).state = "PendingDeletion";
    },
  };
}

/**
 * The KMS provider answering from `fake`: the real provider's code with the
 * fake's `fetch` injected.
 */
export function fakeKmsProvider(
  fake: FakeKms,
  opts: { random?: () => number } = {},
): KekProvider {
  return createKmsProvider({
    fetch: fake.fetch,
    ...(opts.random === undefined ? {} : { random: opts.random }),
  });
}
