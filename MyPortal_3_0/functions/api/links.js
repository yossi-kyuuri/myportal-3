export async function onRequestGet({ env }) {
    const { results = [] } = await env.DB.prepare(
        `SELECT id, title, url, category, description
         FROM links
         ORDER BY title`
    ).all();

    return Response.json(results, {
        headers: {
            "Cache-Control": "public, max-age=60"
        }
    });
}