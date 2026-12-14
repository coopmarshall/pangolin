import { hash, verify } from "@node-rs/argon2";

export async function verifyPassword(
    password: string,
    hash: string
): Promise<boolean> {
    const validPassword = await verify(hash, password, {
        memoryCost: 19456,
        timeCost: 2,
        outputLen: 32,
        parallelism: 1
    });
    return validPassword;
}

export async function hashPassword(password: string): Promise<string> {
    const passwordHash = await hash(password, {
        memoryCost: 19456,
        timeCost: 2,
        outputLen: 32,
        parallelism: 1
    });

    return passwordHash;
}

// A fixed hash computed once at startup and reused whenever there's no real
// user to check a password against, so that path still pays the same
// Argon2id cost as a real wrong-password check. Without this, "no such
// user" answers immediately while "wrong password" takes tens of ms to hash,
// and that timing gap is enough to enumerate registered emails remotely
// (see security-review/finding-05-login-timing-enumeration.md).
let dummyHash: Promise<string> | undefined;
function getDummyHash(): Promise<string> {
    if (!dummyHash) {
        dummyHash = hashPassword("dummy-password-for-constant-time-login");
    }
    return dummyHash;
}

export async function verifyPasswordConstantTime(
    password: string,
    hash: string | null | undefined
): Promise<boolean> {
    const validAgainstHash = await verifyPassword(password, hash ?? (await getDummyHash()));
    // A missing hash can never be a real match, no matter what verify() said
    // against the dummy value.
    return hash != null && validAgainstHash;
}
