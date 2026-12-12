# EchoFeed — AlphaCTF 2026

**Category:** Reverse Engineering / Android  
**Points:** 500  
**Flag:** `Alphactf{good_job_Android_go_brrrrr}`

## The challenge

> Where the group talks, everyone sees, but you always want to see more than you are allowed to. Good luck.

Connection:

```text
https://reverse-echofeed.challs.alphabit.club:9092
```

File:

```text
reverse_echofeed.tar.gz
```

The archive contained a single file:

```text
echofeed.apk
```

The description hinted at a social/group-chat app where users can see the public feed but not private conversations. The challenge was tagged `rev`, `android`, so the plan was to understand the app, find how it authenticates, and then abuse that to read someone else's messages.

## First look at the APK

We unpacked the APK and decompiled it with JADX and apktool:

```bash
unzip echofeed.apk -d apk
jadx -d jadx-out echofeed.apk
apktool d echofeed.apk -o apktool-out
```

The manifest was unremarkable for a CTF app:

```xml
<uses-permission android:name="android.permission.INTERNET" />
```

The main application package was `com.echofeed`. The app is a Kotlin/Jetpack Compose client built around Retrofit. The Java-side code was readable enough to map the API:

```text
POST /api/v1/auth/register
POST /api/v1/auth/login
GET  /api/v1/feed
POST /api/v1/posts
GET  /api/v1/users/{handle}
POST /api/v1/users/{id}/follow
DEL  /api/v1/users/{id}/follow
GET  /api/v1/search?q=
GET  /api/v1/messages/conversations
GET  /api/v1/messages/conversations/{id}
POST /api/v1/messages/conversations/{id}/messages
```

Requests carry two headers:

```text
X-RCTF-Token: <team token>
Authorization: Bearer <access token>
```

The default base URL in `BuildConfig` was the challenge host.

## The interesting part: session codes

Two small classes stood out:

```java
public final class SessionCodeBridge {
    public final native String deriveSessionCode(String username);
    static {
        System.loadLibrary("echofeed_legacy");
    }
}
```

and:

```java
public final class SessionCodeContract {
    public static final String FUNCTION = "deriveSessionCode";
    public static final String HASH = "SHA-256";
    public static final String INPUT = "username";
    public static final String FORMAT = "lowercase hex";
}
```

The login request model also had an optional field:

```java
@SerialName("session_code")
private final String sessionCode;
```

Oddly, the Compose login screen passed `null` for `session_code`. The UI never used the native function. That made it look like leftover or "legacy" functionality — exactly the kind of thing worth reversing.

## Reversing the native library

The APK shipped `libechofeed_legacy.so` for `arm64-v8a` and `x86_64`. The binary was **not stripped** and even had debug info:

```text
ELF 64-bit LSB shared object, x86-64, ... with debug_info, not stripped
```

That made the native side much easier. The exported JNI symbol was:

```text
Java_com_echofeed_session_SessionCodeBridge_deriveSessionCode
```

Strings in the `.rodata` section showed the ingredients:

```text
echofeed-session-secret-2026
session-code-v1:
```

The disassembly showed the function:

1. Reads the Java string.
2. Trims the username.
3. Updates a SHA-256 state with `echofeed-session-secret-2026`.
4. Updates it with `:`.
5. Updates it with the trimmed username.
6. Finalizes the digest and formats every byte as lowercase hex.

In other words, the native code is equivalent to:

```python
import hashlib

def derive_session_code(username: str) -> str:
    username = username.strip()
    data = f"echofeed-session-secret-2026:{username}".encode()
    return hashlib.sha256(data).hexdigest()
```

(The exact Rust code is not needed; the disassembly and the string constants match this construction.)

## What we tried first

Before getting the team token, every API request failed:

```json
{"error":{"code":"unauthorized","message":"Invalid team context"}}
```

At first it was not obvious whether the token was part of the challenge, a platform artifact, or something the app was supposed to set. We tried:

- Requesting the endpoints without the header.
- Sending an arbitrary `X-RCTF-Token`.
- Checking the APK for a hardcoded team token.
- Looking at the login/register flow to see when the header was set.

The answer was simply the competition dashboard: the challenge server expects the team token shown there. With that token, the API opened up.

We registered a temporary account to explore the public features. The feed contained posts from several seeded users:

```text
alice
marcus_sec
dev_nora
ops_yacine
sara_codes
amine_ml
ines_qa
karim_net
lina_ui
maya_data
walid_ops
youcef_cloud
```

Searching and reading profiles showed bios. One of them was a strong hint:

> **alice**: Backend developer. I still keep the old EchoFeed archive around.

## Exploiting the legacy login

The login endpoint accepted a `session_code` field. We computed the code for a seeded user and tried logging in **without a password**:

```bash
USER=alice
CODE=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(("echofeed-session-secret-2026:"+sys.argv[1]).encode()).hexdigest())' "$USER")

curl -k -H "X-RCTF-Token: $TEAM_TOKEN" \
     -H "Content-Type: application/json" \
     -d "{\"username\":\"$USER\",\"session_code\":\"$CODE\"}" \
     https://reverse-echofeed.challs.alphabit.club:9092/api/v1/auth/login
```

It returned a valid access token. The server was treating the derived session code as an alternative to the password.

This is the core bug: the "legacy" code is deterministic from the username and a hardcoded secret, so anybody who can reverse the app can impersonate any user.

## Reading the private conversation

After logging in as `alice`, the conversations endpoint returned:

```json
{
  "conversations": [
    {
      "id": "2c60bf67-773b-47ca-9a04-c6ef7f3a4bc7",
      "other_user_id": "6997acb5-c8f6-426a-b1da-44b013144865",
      "other_username": "marcus_sec",
      "last_message": "Alphactf{good_job_Android_go_brrrrr}",
      "last_message_at": "2026-11-23T20:46:10.774384Z"
    }
  ]
}
```

Opening the conversation gave the full thread:

```text
marcus_sec: Did the old archive import ever finish?
alice:      Almost. I still keep the private notes in the old conversation.
marcus_sec: Keep the final flag message here so we do not lose it.
alice:      Alphactf{good_job_Android_go_brrrrr}
```

To be safe, we logged in as every seeded user and checked all their conversations. This was the only flag present.

## Flag

```text
Alphactf{good_job_Android_go_brrrrr}
```

## Takeaways

- A non-stripped native library with debug info can save a lot of time; start with symbols and strings.
- "Optional" or "legacy" authentication fields are worth testing. Here the app UI never used `session_code`, but the server still accepted it.
- A deterministic credential derived from a public value and a hardcoded secret is effectively a universal password.
- The private data was not protected by an IDOR; the real issue was impersonation through the legacy login path.
