const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  'localtest.me',
  'lvh.me',
  'vcap.me',
  'ah.cn',
  'bj.cn',
  'cq.cn',
  'fj.cn',
  'gd.cn',
  'gs.cn',
  'gx.cn',
  'gz.cn',
  'ha.cn',
  'hb.cn',
  'he.cn',
  'hi.cn',
  'hk.cn',
  'hl.cn',
  'hn.cn',
  'jl.cn',
  'js.cn',
  'jx.cn',
  'ln.cn',
  'mo.cn',
  'nm.cn',
  'nx.cn',
  'qh.cn',
  'sd.cn',
  'sh.cn',
  'sn.cn',
  'sx.cn',
  'tj.cn',
  'tw.cn',
  'xj.cn',
  'xz.cn',
  'yn.cn',
  'zj.cn',
  'web.id',
  // --- Additional ICANN multi-label suffixes (deep600 #17). The
  // generic ccSLD rule below covers com/co/org/... under any ccTLD;
  // these are the country-specific shapes it cannot infer. ---
  'police.uk', 'mod.uk', 'nhs.uk', 'parliament.uk', 'bl.uk',
  'british-library.uk', 'me.uk',
  'act.au', 'nsw.au', 'nt.au', 'qld.au', 'sa.au', 'tas.au', 'vic.au', 'wa.au',
  'csiro.au', 'id.au', 'conf.au', 'oz.au',
  'geek.nz', 'kiwi.nz', 'maori.nz', 'school.nz', 'cri.nz',
  'health.nz', 'parliament.nz', 'metro.tokyo.jp',
  'game.tw', 'ebiz.tw', 'club.tw',
  'in.th', 'mi.th', 'desa.id', 'ponpes.id', 'my.id', 'i.ph',
  'health.vn',
  'gog.pk', 'gon.pk', 'gop.pk', 'gos.pk', 'gkp.pk', 'tv.bd', 'soc.lk', 'web.lk', 'c.la', 'i.la',
  'school.fj',
  'muni.il', 'k12.il', 'idf.il', 'cc.bh', 'me.bh',
  'museum.om', 'med.om',
  'id.ir', 'web.za', 'school.za', 'tm.za', 'law.za',
  'me.ke', 'mobi.ke',
  'me.tz', 'mobi.tz', 'tv.tz', 'hotel.tz', 'eun.eg', 'sci.eg', 'press.ma',
  'art.dz', 'pol.dz', 'soc.dz',
  'intl.tn', 'nat.tn', 'perso.tn', 'tourism.tn',
  'web.ve', 'arts.ve', 'store.ve', 'tec.ve',
  'med.ec', 'fin.ec',
  'web.do', 'art.do', 'sld.do',
  'sld.pa',
  'inf.cu',
  'tv.bo',
  'web.ni',
  'red.sv',
  'sa.cr',
  'art.br', 'blog.br', 'eco.br',
  'emp.br', 'eng.br', 'esp.br', 'etc.br', 'far.br', 'fm.br', 'g12.br', 'gg.br',
  'imb.br', 'inf.br', 'jor.br', 'jus.br', 'leg.br', 'lel.br', 'mat.br',
  'med.br', 'mus.br', 'not.br', 'nts.br', 'odo.br', 'pp.br', 'psc.br',
  'psi.br', 'qsl.br', 'rec.br', 'srv.br', 'tmp.br', 'trd.br', 'tur.br', 'tv.br',
  'vet.br', 'vlog.br', 'zlg.br', 'adm.br', 'adv.br', 'arq.br', 'ato.br', 'bio.br',
  'cim.br', 'cng.br', 'cnt.br', 'ecn.br', 'flog.br', 'fot.br', 'fst.br', 'gfm.br',
  'nut.br', 'ong.br', 'slg.br', 'wiki.br',
  'musica.ar', 'tur.ar',
  'waw.pl',
  'store.ro', 'www.ro', 'arts.ro', 'nt.ro', 'tm.ro',
  'priv.hu', 'sport.hu', 'tm.hu',
  'nome.pt', 'publ.pt',
  'tm.se', 'bd.se', 'brand.se', 'c.se', 'd.se', 'e.se', 'f.se',
  'g.se', 'h.se', 'i.se', 'k.se', 'l.se', 'm.se', 'n.se', 'o.se', 'p.se', 'r.se',
  's.se', 't.se', 'u.se', 'w.se', 'x.se', 'y.se', 'z.se',
  'in.ua',
  'pp.ru',
  'pvt.ge',
  'pp.az',
  'web.tj',
  'prd.fr', 'presse.fr', 'in.rs',
  'unsa.ba', 'unbi.ba',
  'inf.mk', 'aip.ee', 'fie.ee', 'lib.ee', 'med.ee', 'pri.ee',
  'conf.lv', 'id.lv', 'ekloges.cy', 'press.cy', 'tm.mc',
  'mod.gi', 'ltd.co.im', 'plc.co.im', 'tt.im', 'tv.im',
  // --- Private multi-tenant suffixes: unrelated customers get
  // subdomains, so the platform root must never be an equivalent-
  // domain root (a custom rule for one tenant would otherwise widen
  // autofill to every tenant). ---
  'github.io',
  'gitlab.io',
  'bitbucket.io',
  'sourceforge.net',
  'githubusercontent.com',
  'pages.dev',
  'workers.dev',
  'r2.dev',
  'trycloudflare.com',
  'cloudflareaccess.com',
  'vercel.app',
  'now.sh',
  'zeit.co',
  'netlify.app',
  'web.app',
  'firebaseapp.com',
  'appspot.com',
  'blogspot.com',
  'wordpress.com',
  'tumblr.com',
  'typepad.com',
  'livejournal.com',
  'dreamwidth.org',
  'substack.com',
  'ghost.io',
  'beehiiv.com',
  'squarespace.com',
  'wixsite.com',
  'weebly.com',
  'strikingly.com',
  'carrd.co',
  'webflow.io',
  'framer.website',
  'notion.site',
  'gitbook.io',
  'readthedocs.io',
  'rtfd.io',
  'pythonanywhere.com',
  'streamlit.app',
  'hf.space',
  'gradio.live',
  'myshopify.com',
  'atlassian.net',
  'statuspage.io',
  'herokuapp.com',
  // deep2160: more multi-tenant suffixes.
  'github.dev',
  'gitpod.io',
  'csb.app',
  'stackblitz.io',
  'ngrok.app',
  'fly.dev',
  'fly.io',
  'railway.app',
  'up.railway.app',
  'render.com',
  'onrender.com',
  'deno.dev',
  'supabase.co',
  'run.app',
  'cloudfunctions.net',
  'storage.googleapis.com',
  's3.amazonaws.com',
  'azurewebsites.net',
  'cloudapp.net',
  'cloudapp.azure.com',
  'trafficmanager.net',
  'azureedge.net',
  'azurefd.net',
  'azurestaticapps.net',
  'blob.core.windows.net',
  'queue.core.windows.net',
  'table.core.windows.net',
  'file.core.windows.net',
  'database.windows.net',
  'documents.azure.com',
  'search.windows.net',
  'glitch.me',
  'repl.co',
  'replit.app',
  'replit.dev',
  'surge.sh',
  'ngrok.io',
  'ngrok-free.app',
  'duckdns.org',
  'no-ip.org',
  'no-ip.com',
  'dyndns.org',
  'ddns.net',
  'zapto.org',
  'hopto.org',
  'sytes.net',
  'myftp.org',
  'servegame.com',
  'bubbleapps.io',
  'softr.app',
  'glide.page',
  'lovable.app',
  // deep2040: more multi-tenant platform suffixes (PSL private
  // section shapes): a tenant host must never collapse to the
  // platform root as an equivalent-domain root.
  'cloudfront.net',
  'amazonaws.com',
  'amplifyapp.com',
  'elasticbeanstalk.com',
  'awsapps.com',
  'elb.amazonaws.com',
  'a.run.app',
  'r2.cloudflarestorage.com',
  // deep3000: more multi-tenant suffixes.
  'vault.azure.net',
  'servicebus.windows.net',
  'firebasestorage.googleapis.com',
  'scm.azurewebsites.net',
  'azure-api.net',
  'azurecontainer.io',
  'digitaloceanspaces.com',
  'linodeobjects.com',
  'backblazeb2.com',
  'wasabisys.com',
  'githubpreview.dev',
  'koyeb.app',
  // deep3120: tenant suffixes under an already-listed platform root
  // (the tenant label sits one level deeper than the root).
  'app.github.dev',
  'preview.app.github.dev',
  'eu.pythonanywhere.com',
  'readthedocs.org',
  'herokudns.com',
  // deep4320: more multi-tenant suffixes. Free-subdomain registries and
  // CentralNic second-level domains (uk.com family): every registrant
  // is unrelated, so the suffix itself must never be a root.
  'ts.net', 'eu.org', 'us.org',
  'uk.com', 'uk.net', 'gb.com', 'gb.net', 'hu.com', 'no.com', 'se.com',
  'se.net', 'de.com', 'eu.com', 'us.com', 'uy.com', 'za.com', 'br.com',
  'cn.com', 'jpn.com', 'kr.com', 'qc.com', 'ru.com', 'sa.com', 'tw.com',
  'gr.com', 'ae.org', 'africa.com', 'ar.com', 'co.com', 'com.de', 'in.net',
  // Identity/support/site-builder tenants: <tenant>.<platform>.
  'auth0.com', 'okta.com', 'oktapreview.com', 'slack.com',
  'bandcamp.com', 'medium.com', 'hashnode.dev', 'square.site',
  'codeberg.page', 'loca.lt', 'serveo.net', 'shinyapps.io', 'itch.io',
  'zendesk.com', 'freshdesk.com', 'sharepoint.com', 'onmicrosoft.com',
  'b2clogin.com', 'force.com', 'lightning.force.com',
  'my.salesforce.com', 'webnode.page', 'jimdosite.com',
  'godaddysites.com', 'bigcartel.com', 'convex.site', 'nhost.run',
  'clerk.accounts.dev',
  // deep5040: more simple multi-tenant suffixes (regional shapes
  // like <region>.r.appspot.com are covered by the r.appspot.com
  // entry itself; no region-pattern widening beyond it).
  'r.appspot.com', 'pages.gitlab.io', 'convex.cloud',
  'okta-emea.com', 'vf.force.com', 'content.force.com',
  // deep6240: Azure Container Apps / Modal tenant hosts.
  'azurecontainerapps.io', 'modal.run',
  // deep31440: more direct tenant suffixes (<tenant>.<platform>):
  // identity, support, site-builder, database and SaaS tenants.
  // A miss collapses every tenant to the platform root as one
  // equivalent-domain root; listing the suffix only narrows rules.
  'service-now.com', 'zoom.us', 'zoomgov.com', 'webex.com',
  'onelogin.com', 'kinde.com', 'authkit.app', 'frontegg.com',
  'logto.app', 'supabase.in', 'firebaseio.com', 'hasura.app',
  'appwrite.io', 'appwrite.global', 'b4a.app', 'wpengine.com',
  'pantheonsite.io', 'readme.io', 'intercom.help',
  'list-manage.com', 'sendgrid.net', 'codepen.io',
  'snowflakecomputing.com', 'azuredatabricks.net', 'mongodb.net',
  'neon.tech', 'turso.io', 'successfactors.com',
  'successfactors.eu', 'sapsf.com', 'sapsf.eu', 'ariba.com',
  'custhelp.com', 'qualtrics.com', 'typeform.com',
  'powerappsportals.com', 'salesforce-sites.com',
  'visualforce.com', 'googleusercontent.com',
  // deep31440: tenant-under-a-fixed-label shapes. The tenant label
  // sits left of a fixed service label, so that whole label chain
  // is the suffix (functions.supabase.co, my.site.com, ...).
  'functions.supabase.co', 'storage.supabase.co',
  'my.site.com', 'sandbox.my.site.com',
  'dynamics.com', 'oraclecloud.com', 'amazoncognito.com',
  'on.aws', 'firebasedatabase.app', 'platform.sh',
  'platformsh.site', 'myworkday.com', 'myworkdayjobs.com',
  'workday.com',
  // deep43440 C2: Bolt / Mintlify tenant hosts.
  'bolt.host', 'mintlify.app', 'mintlify.site',
  // deep55440 B6: more direct tenant suffixes (<tenant>.<platform>):
  // support/help-center, commerce/course, site-builder and SaaS
  // tenants. Listing only narrows equivalent-domain rules.
  'helpscoutdocs.com', 'gorgias.help', 'hs-sites.com',
  'hubspotpagebuilder.com', 'mybigcommerce.com', 'gumroad.com',
  'lemonsqueezy.com', 'teachable.com', 'mykajabi.com', 'ck.page',
  'sanity.studio', 'base44.app', 'upstash.io', 'psdb.cloud',
  'instatus.com',
]);

// Second-level labels that registries under a ccTLD reserve as
// public suffixes (com.be, co.th, org.ua, ...). Enumerating every
// ccTLD combination in the set above will always lag the PSL, and a
// miss truncates a registrable domain to its public suffix
// (amazon.com.be -> com.be), which then acts as an equivalent-domain
// root for every registrant under it. Treating <label>.<ccTLD> as a
// suffix for these labels is the safe direction: at worst a rule is
// narrower than the PSL (one tenant's host stays distinct), never
// wider.
const CC_SECOND_LEVEL_SUFFIX_LABELS = new Set([
  'com', 'co', 'org', 'net', 'ac', 'gov', 'edu', 'sch', 'go', 'or', 'ne',
  'ad', 'ed', 'gr', 'lg', 'idv', 'per', 'firm', 'info', 'biz', 'name',
  'pro', 'mil', 'int', 'asn', 'nic', 'res', 'gen', 'ind', 'pe', 're',
  'sc', 'es', 'hs', 'ms', 'kg', 'gob', 'gouv', 'govt', 'gub', 'plc',
  'ltd', 'asso', 'nom',
  // deep31440: locality / profession second-level labels registries
  // reserve under ccTLDs (k12.<cc>, lib.<cc>, school.<cc>, ...).
  'k12', 'cc', 'lib', 'school', 'police', 'gc',
]);

// deep31440: US locality third labels (school/library/civic and
// major-city names) that form public suffixes under <state>.us.
const US_LOCALITY_LABELS = new Set([
  'k12', 'cc', 'lib', 'state', 'dst', 'gov', 'edu', 'police',
  'fire', 'sheriff', 'court', 'county', 'city', 'town', 'village',
  'borough', 'parish', 'public', 'schools', 'library',
  'new-york', 'los-angeles', 'chicago', 'houston', 'phoenix',
  'philadelphia', 'san-antonio', 'san-diego', 'dallas', 'austin',
  'seattle', 'denver', 'boston', 'portland', 'las-vegas', 'detroit',
  'memphis', 'nashville', 'baltimore', 'milwaukee', 'albuquerque',
  'tucson', 'fresno', 'sacramento', 'kansas-city', 'atlanta',
  'miami', 'minneapolis', 'cleveland', 'wichita', 'tampa', 'tulsa',
  'honolulu', 'st-louis', 'pittsburgh', 'cincinnati', 'anchorage',
  'orlando', 'newark', 'lincoln', 'buffalo', 'reno', 'boise',
  'richmond', 'spokane', 'des-moines', 'tacoma', 'modesto',
  'oxnard', 'fayetteville', 'aurora', 'yonkers', 'amarillo',
  'norfolk', 'chesapeake', 'garland', 'irving', 'hialeah',
  'fremont', 'baton-rouge', 'san-bernardino', 'fontana',
  'moreno-valley', 'huntington-beach', 'glendale', 'scottsdale',
  'lubbock', 'madison', 'chandler', 'gilbert', 'plano', 'irvine',
  'durham', 'toledo', 'jersey-city', 'st-petersburg', 'laredo',
  'winston-salem', 'north-las-vegas', 'corpus-christi',
  'greensboro', 'lexington', 'riverside', 'stockton', 'bakersfield',
  'arlington', 'oakland', 'tulsa', 'arlington', 'wichita',
]);

const AU_STATE_LABELS = new Set(['act', 'nsw', 'nt', 'qld', 'sa', 'tas', 'vic', 'wa']);

// Length (in labels) of the public suffix of `labels`, or 0 when no
// multi-label suffix rule applies. A result equal to labels.length
// means the host IS a public suffix and can never be an equivalent
// domain root.
function publicSuffixLength(labels: string[]): number {
  // Longest match wins: edu.nsw.au (pattern) beats nsw.au (listed).
  let length = 0;
  for (let index = 0; index < labels.length; index += 1) {
    if (MULTI_LABEL_PUBLIC_SUFFIXES.has(labels.slice(index).join('.'))) {
      length = labels.length - index;
      break;
    }
  }
  const tld = labels[labels.length - 1];
  const second = labels[labels.length - 2];
  const third = labels[labels.length - 3];
  // deep2040: regional AWS tenant suffixes whose region label varies:
  // <api>.execute-api.<region>.amazonaws.com and
  // <bucket>.s3-website-<region>.amazonaws.com /
  // <bucket>.s3-website.<region>.amazonaws.com.
  // deep2880: <bucket>.s3.<region>.amazonaws.com likewise — without
  // this every bucket in a region collapsed to <region>.amazonaws.com
  // as one equivalent-domain root.
  if (tld === 'com' && second === 'amazonaws') {
    if (labels.length >= 4 && labels[labels.length - 4] === 'execute-api') length = Math.max(length, 4);
    if (labels.length >= 4 && labels[labels.length - 4] === 's3') length = Math.max(length, 4);
    if (third?.startsWith('s3-website-')) length = Math.max(length, 3);
    if (labels.length >= 4 && labels[labels.length - 4] === 's3-website') length = Math.max(length, 4);
    // deep3000: <name>.<region>.elb.amazonaws.com,
    // <bucket>.s3-<region>.amazonaws.com,
    // <bucket>.s3.dualstack.<region>.amazonaws.com.
    if (third === 'elb') length = Math.max(length, 4);
    if (third?.startsWith('s3-') && !third.startsWith('s3-website')) length = Math.max(length, 3);
    if (labels.length >= 5 && labels[labels.length - 5] === 's3'
      && labels[labels.length - 4] === 'dualstack') length = Math.max(length, 5);
    // deep3120: <bucket>.s3-fips.<region>.amazonaws.com and
    // <bucket>.s3-object-lambda.<region>.amazonaws.com.
    if (labels.length >= 4
      && (labels[labels.length - 4] === 's3-fips'
        || labels[labels.length - 4] === 's3-object-lambda')) {
      length = Math.max(length, 4);
    }
    // <bucket>.s3-accelerate.dualstack.amazonaws.com.
    if (labels.length >= 4 && labels[labels.length - 4] === 's3-accelerate'
      && third === 'dualstack') length = Math.max(length, 4);
  }
  // deep3120: regional tenant suffixes — the region label varies, so
  // <tenant>.<region>.<base> must keep the tenant label; with only
  // the base listed every tenant in a region collapsed to
  // <region>.<base> as one equivalent-domain root.
  const regionalTenantBases: Array<[string, string]> = [
    ['digitaloceanspaces', 'com'],
    ['linodeobjects', 'com'],
    ['azurecontainer', 'io'],
    ['elasticbeanstalk', 'com'],
    // deep6240: <app>.<env>.<region>.azurecontainerapps.io — with
    // only the base listed every tenant in a region collapsed to
    // <region>.azurecontainerapps.io. (modal.run tenants sit
    // directly under the base, so the suffix entry alone is right;
    // a regional rule would reject <tenant>.modal.run outright.)
    ['azurecontainerapps', 'io'],
    // deep31440: <tenant>.<region>.<base> identity/database/hosting
    // tenants (tenant.us.auth0.com, db.region.turso.io, ...). Only
    // applied at 4+ labels below, so a direct <tenant>.<base> host
    // keeps its own root.
    ['auth0', 'com'],
    ['nhost', 'run'],
    ['firebasedatabase', 'app'],
    ['platform', 'sh'],
    ['snowflakecomputing', 'com'],
    ['mongodb', 'net'],
    ['turso', 'io'],
    ['azuredatabricks', 'net'],
  ];
  // deep31440: the auth0/nhost/firebase/platform/database bases
  // also serve direct <tenant>.<base> hosts (3 labels), which must
  // stay their own root; their regional shape is 4+ labels. The
  // older bases have no direct-tenant shape, so 3 labels there is
  // the bare <region>.<base> endpoint and stays a suffix.
  const directTenantRegionalBases = new Set([
    'auth0', 'nhost', 'firebasedatabase', 'platform',
    'snowflakecomputing', 'mongodb', 'turso', 'azuredatabricks',
  ]);
  for (const [base, baseTld] of regionalTenantBases) {
    const minLabels = directTenantRegionalBases.has(base) ? 4 : 3;
    if (tld === baseTld && second === base && labels.length >= minLabels) {
      length = Math.max(length, 3);
    }
  }
  // deep6240: <project>.<region>.r.appspot.com — with only
  // r.appspot.com listed every project in a region collapsed to
  // <region>.r.appspot.com as one equivalent-domain root.
  // (Legacy <project>.appspot.com keeps its own listed suffix, and
  // a four-label <tenant>.r.appspot.com host stays its own root.)
  if (tld === 'com' && second === 'appspot' && third === 'r'
    && labels.length >= 5) {
    length = Math.max(length, 4);
  }
  // deep6240: <app>.<partition>.azurestaticapps.net — with only the
  // base listed every app in a partition collapsed to
  // <partition>.azurestaticapps.net.
  if (tld === 'net' && second === 'azurestaticapps' && labels.length >= 4) {
    length = Math.max(length, 3);
  }
  // <bucket>.s3.<region>.backblazeb2.com / wasabisys.com, and the
  // s3-<region> spelling; the bare s3.<region> endpoint is itself a
  // suffix and never a root.
  if ((second === 'backblazeb2' || second === 'wasabisys') && tld === 'com') {
    if (labels.length >= 4 && labels[labels.length - 4] === 's3') length = Math.max(length, 4);
    if (third?.startsWith('s3-')) length = Math.max(length, 3);
    if (third === 's3') length = Math.max(length, 3);
  }
  // Gitpod workspaces: <id>.ws-<region>.gitpod.io.
  if (tld === 'io' && second === 'gitpod' && third?.startsWith('ws-')) {
    length = Math.max(length, 3);
  }
  // deep31440: fixed-label tenant chains whose middle label varies
  // (region / datacenter / instance), so no static suffix entry can
  // express them. Each keeps the tenant label in the root instead
  // of collapsing every tenant in a region to one equivalent root.
  const fourth = labels[labels.length - 4];
  // <domain>.auth[.-fips].<region>.amazoncognito.com
  if (tld === 'com' && second === 'amazoncognito'
    && (fourth === 'auth' || fourth === 'auth-fips')) {
    length = Math.max(length, 4);
  }
  // <id>.lambda-url.<region>.on.aws
  if (tld === 'aws' && second === 'on' && fourth === 'lambda-url') {
    length = Math.max(length, 4);
  }
  // <id>.appsync[-realtime]-api.<region>.amazonaws.com
  if (tld === 'com' && second === 'amazonaws'
    && (fourth === 'appsync-api' || fourth === 'appsync-realtime-api'
      || fourth === 'appsync')) {
    length = Math.max(length, 4);
  }
  // <org>.crm[<n>].dynamics.com (and .dynamics.cn-style ccTLDs)
  if (second === 'dynamics' && third?.startsWith('crm')) {
    length = Math.max(length, 3);
  }
  // <tenant>.fa.<region>.oraclecloud.com and sibling Fusion/IDCS
  // service labels; <tenant>.oraclecloud.com stays direct.
  if (tld === 'com' && second === 'oraclecloud' && labels.length >= 5
    && ['fa', 'login', 'idcs', 'ocp', 'hcm', 'erp'].includes(fourth || '')) {
    length = Math.max(length, 4);
  }
  // <name>.<region>.cloudapp.azure.com (legacy <name>.cloudapp.net
  // is listed); <name>.cloudapp.azure.com stays direct.
  if (tld === 'com' && second === 'azure' && third === 'cloudapp'
    && labels.length >= 5) {
    length = Math.max(length, 4);
  }
  // <tenant>.wd<n>.myworkday[jobs].com datacenter shapes.
  if (tld === 'com' && (second === 'myworkday' || second === 'myworkdayjobs')
    && /^wd\d+$/.test(third || '')) {
    length = Math.max(length, 3);
  }
  // deep55440 B6: <service>.<region>.run.app and
  // <function>.<region>.cloudfunctions.net — with only the base
  // listed every tenant in a region collapsed to
  // <region>.run.app / <region>.cloudfunctions.net as one root.
  // Only at 4+ labels, so a direct <tenant>.run.app host
  // (alice.run.app) keeps its own root via the listed suffix.
  if (((tld === 'app' && second === 'run')
    || (tld === 'net' && second === 'cloudfunctions'))
    && labels.length >= 4) {
    length = Math.max(length, 3);
  }
  // Neon endpoints under aws.neon.tech, graduated by depth:
  // <endpoint>.aws.neon.tech (4 labels, suffix 3),
  // <endpoint>.<region>.aws.neon.tech (5, suffix 4) and
  // <endpoint>.<cell>.<region>.aws.neon.tech (6+, suffix 5) —
  // the fixed suffix 4 collapsed every endpoint in a cell to
  // <cell>.<region>.aws.neon.tech. The bare aws.neon.tech host
  // is the platform suffix itself, never a root. (Direct
  // <endpoint>.neon.tech and <endpoint>.<region>.neon.tech are
  // covered by the listed neon.tech suffix.)
  if (tld === 'tech' && second === 'neon' && third === 'aws') {
    if (labels.length >= 6) length = Math.max(length, 5);
    else if (labels.length === 5) length = Math.max(length, 4);
    else length = Math.max(length, 3);
  }
  // <account>.<region>.<cloud>.snowflakecomputing.com
  if (tld === 'com' && second === 'snowflakecomputing'
    && labels.length >= 5
    && ['aws', 'azure', 'gcp'].includes(third || '')) {
    length = Math.max(length, 4);
  }
  // <id>.ct.sendgrid.net click-tracking tenants.
  if (tld === 'net' && second === 'sendgrid' && third === 'ct') {
    length = Math.max(length, 3);
  }
  // Blogspot country domains: <blog>.blogspot.<ccTLD> and
  // <blog>.blogspot.co.<ccTLD> shapes.
  if (tld.length === 2 && second === 'blogspot') length = Math.max(length, 2);
  if (tld.length === 2 && third === 'blogspot'
    && second && CC_SECOND_LEVEL_SUFFIX_LABELS.has(second)) {
    length = Math.max(length, 3);
  }
  // US/CA geography (PSL): <state>.us and <province>.ca are public
  // suffixes themselves, as are locality chains under them
  // (k12.ca.us, cc.ca.us, lib.ca.us, <city>.ca.us, ...). Without
  // this, every registrant under ca.us / on.ca collapsed to that
  // geographic root as one equivalent domain.
  if ((tld === 'us' || tld === 'ca') && second?.length === 2) {
    length = Math.max(length, 2);
    if (third && US_LOCALITY_LABELS.has(third)) {
      length = Math.max(length, 3);
    }
  }
  // Australian state sector suffixes: edu.nsw.au, gov.vic.au, ...
  if (tld === 'au' && AU_STATE_LABELS.has(second || '') && third
    && ['edu', 'gov', 'com', 'net', 'org', 'asn', 'id'].includes(third)) {
    length = Math.max(length, 3);
  }
  // Generic ccSLD: <reserved label>.<ccTLD>.
  if (tld.length === 2 && second && CC_SECOND_LEVEL_SUFFIX_LABELS.has(second)) {
    length = Math.max(length, 2);
  }
  return length;
}

function extractHost(input: string): string {
  let raw = input.trim().toLowerCase();
  if (!raw) return '';
  raw = raw.replaceAll('\\', '/');
  // deep31440: whitespace/control inside the value is never a host;
  // the old fallback split could launder "exa mple.com" fragments.
  if (/[\s\u0000-\u001f\u007f]/.test(raw)) return '';

  // deep31440: only http/https URLs name a web host. Other schemes
  // (ftp:, chrome-extension:, androidapp:, javascript:) must not
  // collapse to their authority as an equivalent-domain root.
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(raw);
  if (scheme && scheme[1] !== 'http' && scheme[1] !== 'https') return '';
  // A bare scheme without // (javascript:..., data:...) is not a host.
  if (!scheme && /^[a-z][a-z0-9+.-]*:/i.test(raw)
    && !/^[^/:]+:\d+(?:[/?#]|$)/.test(raw)) return '';

  try {
    const candidate = scheme ? raw : `https://${raw.replace(/^\/\//, '')}`;
    const parsed = new URL(candidate);
    raw = parsed.hostname;
  } catch {
    // deep31440: a malformed authority (bad/out-of-range port,
    // broken userinfo) is refused, never repaired by stripping the
    // port in a fallback split — example.com:99999 is not a rule
    // for example.com.
    return '';
  }

  let leadingStars = 0;
  while (raw[leadingStars] === '*') leadingStars += 1;
  if (leadingStars > 0 && raw[leadingStars] === '.') raw = raw.slice(leadingStars + 1);
  while (raw.startsWith('.')) raw = raw.slice(1);
  while (raw.endsWith('.')) raw = raw.slice(0, -1);
  return raw;
}

function isValidHost(host: string): boolean {
  if (!host || host.length > 253 || !host.includes('.')) return false;
  if (host.includes('..') || /[:/\s]/.test(host)) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return false;
  const labels = host.split('.');
  // deep31440: the TLD is alphabetic (or a punycode xn-- label);
  // example.123 / example.c0m are not registrable roots.
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,}$/.test(tld)
    && !/^xn--[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(tld)) return false;
  return labels.every((label) => (
    label.length > 0
    && label.length <= 63
    && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  ));
}

export function normalizeEquivalentDomain(value: unknown): string {
  const host = extractHost(String(value || ''));
  if (!isValidHost(host)) return '';
  // deep5760: wildcard-DNS services encode the tenant IP in the host
  // itself; truncating to a registrable root would make every
  // tenant equivalent. Keep the full host (narrower), bare service
  // domains are never roots.
  if (host === 'nip.io' || host === 'sslip.io' || host === 'xip.io') return '';
  if (host.endsWith('.nip.io') || host.endsWith('.sslip.io') || host.endsWith('.xip.io')) return host;

  const labels = host.split('.');
  const suffixLength = publicSuffixLength(labels);
  if (suffixLength > 0) {
    // The host is itself a public suffix (com.be, github.io,
    // net.cn): it must never become an equivalent-domain root, or
    // every registrant/tenant under it would share credentials.
    if (suffixLength >= labels.length) return '';
    return labels.slice(labels.length - suffixLength - 1).join('.');
  }

  return labels.length >= 2 ? labels.slice(-2).join('.') : '';
}

export function isValidEquivalentDomain(value: unknown): boolean {
  return !!normalizeEquivalentDomain(value);
}
