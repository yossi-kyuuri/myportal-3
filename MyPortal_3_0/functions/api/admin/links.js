function json(data, status = 200) {
    return Response.json(data, {
        status,
        headers: { "Cache-Control": "no-store" }
    });
}

// Cloudflare Accessによる保護を必須にする。
// このヘッダー確認だけでは認証の証明にならない。
function isAccessPresent(request) {
    return Boolean(
        request.headers.get("Cf-Access-Jwt-Assertion")
    );
}

function validateUrl(value) {
    try {
        const u = new URL(value);

        if (u.protocol !== "https:") return false;
        if (u.username || u.password) return false;

        const h = u.hostname.toLowerCase();

        if (
            h === "localhost" ||
            h.endsWith(".localhost") ||
            h.endsWith(".local") ||
            h === "127.0.0.1" ||
            h.startsWith("10.") ||
            h.startsWith("192.168.") ||
            h === "169.254.169.254" ||
            /^172\.(1[6-9]|2\d|3[01])\./.test(h)
        ) return false;

        return true;
    } catch {
        return false;
    }
}

export async function onRequestPost({ request, env }) {
    if (!isAccessPresent(request)) {
        return json({ error: "管理者認証が必要です。" }, 401);
    }

    let body;

    try {
        body = await request.json();
    } catch {
        return json({ error: "JSONが不正です。" }, 400);
    }

    const title = String(body.title || "").trim().slice(0, 80);
    const url = String(body.url || "").trim();
    const category = String(body.category || "その他").trim().slice(0, 40);
    const description = String(body.description || "").trim().slice(0, 240);

    if (!title || !validateUrl(url)) {
        return json({ error: "入力内容を確認してください。" }, 400);
    }

    try {
        await env.DB.prepare(
            `INSERT INTO links
             (title, url, category, description)
             VALUES (?, ?, ?, ?)`
        ).bind(
            title,
            new URL(url).href,
            category || "その他",
            description
        ).run();

        return json({ ok: true }, 201);
    } catch {
        return json({ error: "登録できませんでした。URLの重複を確認してください。" }, 409);
    }
}

export async function onRequestDelete({ request, env }) {
    if (!isAccessPresent(request)) {
        return json({ error: "管理者認証が必要です。" }, 401);
    }

    let body;

    try {
        body = await request.json();
    } catch {
        return json({ error: "JSONが不正です。" }, 400);
    }

    const id = Number(body.id);

    if (!Number.isSafeInteger(id) || id <= 0) {
        return json({ error: "IDが不正です。" }, 400);
    }

    await env.DB.prepare(
        "DELETE FROM links WHERE id = ?"
    ).bind(id).run();

    return json({ ok: true });
}