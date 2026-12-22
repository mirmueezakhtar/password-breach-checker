// Looks a password up in Have I Been Pwned without sending it.
// Only the first 5 of 40 characters of its SHA-1 hash leave the browser. The server answers with every
// known hash that starts like this (several hundred), and the comparison happens here.

export async function sha1(text) {
  const bytes = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

/** Lines look like "0018A45C4D1DEF81644B54AB7F969B88D65:10". Lines with 0 are padding. */
export function findCount(body, suffix) {
  for (const line of body.split("\n")) {
    const [hash, count] = line.trim().split(":");
    if (hash === suffix) return Number(count) || 0;
  }
  return 0;
}

export async function lookup(password, fetcher = fetch) {
  const hash = await sha1(password);
  const prefix = hash.slice(0, 5);
  let r;
  try {
    // padding hides from someone who watches the network how many hashes came back
    r = await fetcher(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { "Add-Padding": "true" } });
  } catch {
    throw new Error("No connection to haveibeenpwned.com. The strength check still works.");
  }
  if (!r.ok) throw new Error(`haveibeenpwned.com answered with error ${r.status}. Try again in a minute.`);
  return { count: findCount(await r.text(), hash.slice(5)), prefix, hash };
}
