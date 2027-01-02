# Mojo Social Hub

First version: connect the Jex accounts on X, Threads, Facebook and Instagram,
send a test post to each, and read the replies. It proves how much access each
network really gives before the library, composer and calendar are built on top.

## What it does

- The public home page, privacy policy and terms are open to everyone.
- The owner signs in at `/owner` with the server's admin password. Other
  businesses sign in at `/login`. Each sees only its own accounts and posts.
- The owner creates one-time invite and new-password links under **Customers**.
- Customers can connect only the networks in `HUB_CUSTOMER_NETWORKS`, TikTok by
  default. X bills every post to the owner's credit, and Threads and Meta need
  Meta's App Review before other businesses can connect.
- **Connect** sends you to the network to approve access, then stores the
  access token encrypted in a local database. Tokens are never shown on a page
  and never written to logs.
- **Write a post for several profiles** sends one post to every profile you tick.
  Each profile gets its own result. One failing does not stop the others, and
  "Try again" resends only the one that failed. Pressing Publish twice sends once.
  A delivery the hub was cut off from mid-send is never resent until you tick that
  you looked at the profile. Sending happens while the page loads; there is no
  background worker or scheduling yet.
- **Scheduling.** Give a date and time in the composer and the hub sends the post
  by itself. Times are read in `HUB_TIMEZONE`. A thread inside the web process
  looks for due posts every 20 seconds (`HUB_SCHEDULER=off` stops it), so run one
  Gunicorn worker. A post more than an hour overdue (the hub was down) is marked
  failed instead of sent late, and a failure is never retried automatically.
  Each profile can have its own caption. The assistant tools can schedule and
  cancel too, but only on a connection allowed to publish.
- Results: once a day the scheduler reads each Instagram, Facebook and X profile's posts from
  the last 30 days and saves their numbers, plus one copy per day, for the Insights page and
  the assistant's `post_results` tool. X bills each post it returns, so X is never read more
  than once a day. Views, saves and clicks on Instagram and Facebook need `META_INSIGHTS=on`
  after the two permissions are added to the Meta app; until then the hub shows likes,
  comments and shares and says why the rest is missing.
- **Use the hub from Claude or ChatGPT.** Add `https://hub.mojosystems.io/mcp` as a
  custom connector. The assistant sends you to the hub to sign in and approve it.
  By default it can only prepare posts, which you publish in the hub; tick
  "Prepare and publish" to let it publish a post it prepared when you tell it to.
  It never sees passwords or network keys, its own tokens are stored hashed, and
  "Remove" on the home page cuts it off. Code is in `hub/assistant.py`.
- **Test post** has two steps. You write, the hub shows exactly what will be
  published, and only "Publish now" sends it.
- **Read replies** lists replies or comments on a post sent from the hub. On X
  it lists recent mentions, which X bills at a fraction of a cent each.

LinkedIn posts go to the personal profile of whoever signs in, as text. The
LinkedIn app needs two products, both granted without review: "Sign In with
LinkedIn using OpenID Connect" and "Share on LinkedIn". Posting to a company
page needs LinkedIn's Community Management API, which is granted by application
to a separate app, so it is not built yet. A LinkedIn sign-in lasts about 60
days and then has to be connected again.

TikTok works differently: the hub sends a video file to the account's TikTok
inbox as a draft, and you finish and post it inside TikTok. Posting directly
needs TikTok's app review and audit, which refuse tools built for private use.

One Meta sign-in connects every Facebook Page you tick and the Instagram
professional account linked to each Page.

## Not in this version

- Pictures are given as a public web address. Uploading from the asset library
  and serving pictures from the hub comes with the composer.
- No scheduling, no calendar, no replying from the hub yet.
- The database is a single SQLite file, which is enough for one business. It
  moves to Postgres when the hub serves more than one.

## Run it locally

    python3 -m venv venv && venv/bin/pip install -r requirements-dev.txt
    cp .env.example .env      # fill in the three HUB_ secrets
    set -a && . ./.env && set +a
    HUB_BASE_URL=http://127.0.0.1:5010 venv/bin/flask --app wsgi run --port 5010
    venv/bin/python -m pytest

The tests never contact a real network. Real sign-in needs the public address,
because each network only sends people back to an address registered with it.

## Put it on the second server

1. DNS: add an A record for `hub.mojosystems.io` pointing at the second server.
2. Clone this repository to `/srv/social-hub`, create `venv`,
   install `requirements.txt`.
3. Copy `.env.example` to `.env`, `chmod 600 .env`, and fill it in.
4. Install `deploy/social-hub.service` and `deploy/nginx-hub.conf`, then run
   Certbot for the address.
5. Register these callback addresses with the networks:
   - X app, User authentication settings, type "Web app":
     `https://hub.mojosystems.io/callback/x`
   - Meta app, Threads use case, redirect URLs:
     `https://hub.mojosystems.io/callback/threads`
   - Meta app, Facebook Login for Business, valid OAuth redirect URIs:
     `https://hub.mojosystems.io/callback/meta`
   - TikTok app, Login Kit, redirect URI:
     `https://hub.mojosystems.io/callback/tiktok`
   - LinkedIn app, Auth, authorized redirect URLs:
     `https://hub.mojosystems.io/callback/linkedin`

The web server in front of the hub must accept bodies up to 65 MB, because
TikTok videos are uploaded through the hub.

Keep `HUB_TOKEN_KEY` safe. If it is lost or changed, the stored tokens cannot
be read and every account has to be connected again.

## Layout

    hub/app.py            pages and the sign-in flow
    hub/store.py          database and token encryption
    hub/providers/        one module per network
    tests/                129 tests against stand-in networks
    deploy/               systemd unit and nginx site
