// ══════════════════════════════════════════════════════════════════════════
// الأمن السيبراني — وزارة الداخلية — ملف الموقع فقط (بدون بوت)
// البوت في ملف ثاني على استضافة ثانية، والاثنين يتكلمون عن طريق نفس قاعدة MongoDB.
// ══════════════════════════════════════════════════════════════════════════
const express = require("express");
const session = require("express-session");
const crypto = require("crypto");
const mongoose = require("mongoose");
const { PermissionFlagsBits } = require("discord.js");   // لأسماء الصلاحيات فقط — الموقع ما يسجّل دخول بأي بوت

// ══════════════════════════════════════════════════════════════════════════
// 1) الإعدادات — من Environment Variables
//    MONGO_URI لازم يكون نفس اللي في البوت بالضبط
// ══════════════════════════════════════════════════════════════════════════
const CONFIG = {
    DISCORD_CLIENT_ID: process.env.DISCORD_CLIENT_ID || "",
    DISCORD_CLIENT_SECRET: process.env.DISCORD_CLIENT_SECRET || "",
    DISCORD_CALLBACK_URL: process.env.DISCORD_CALLBACK_URL || "",   // مثال: https://xxx.com/auth/discord/callback
    MONGO_URI: process.env.MONGO_URI || "",
    VOICE_MONGO_URI: process.env.VOICE_MONGO_URI || "",   // اختياري: رابط القاعدة الثانية للتسجيلات الصوتية (لازم نفس اللي في البوت)
    VOICE_MONGO_URI_2: process.env.VOICE_MONGO_URI_2 || "",   // اختياري: قاعدة التسجيلات الاحتياطية (لازم نفس اللي في البوت وبنفس الترتيب)
    VOICE_MONGO_URI_3: process.env.VOICE_MONGO_URI_3 || "",
    SESSION_SECRET: process.env.SESSION_SECRET || "غيّر_هذا_السر_2026",
    // اختياري: لو عنوان الاستضافة محظور من ديسكورد (Cloudflare 1015) مرّر طلبات ديسكورد عبر Cloudflare Worker (ملف discord-proxy-worker.js)
    DISCORD_API_BASE: (process.env.DISCORD_API_BASE || "https://discord.com/api").replace(/\/+$/, ""),   // مثال: https://xxxx.workers.dev/api
    DISCORD_PROXY_KEY: process.env.DISCORD_PROXY_KEY || "",
    PORT: process.env.PORT || 7800,
    SITE_NAME: "الأمن السيبراني",
    SITE_SUB: "وزارة الداخلية",
};

// ══════════════════════════════════════════════════════════════════════════
// 2) قاعدة البيانات
// ══════════════════════════════════════════════════════════════════════════
mongoose.connect(CONFIG.MONGO_URI)
    .then(() => console.log("✅ MongoDB connected"))
    .catch(err => console.log("❌ MongoDB error:", err));

// قاعدة التسجيلات الصوتية (قاعدة ثانية مستقلة) — لو VOICE_MONGO_URI فاضي تنحفظ بنفس القاعدة الرئيسية مثل قبل
// 🗄️ ويدعم قواعد احتياطية (VOICE_MONGO_URI_2 / _3): الموقع يقرأ من كل القواعد، والبوت هو اللي يحوّل بينها
const VOICE_URIS = [CONFIG.VOICE_MONGO_URI, CONFIG.VOICE_MONGO_URI_2, CONFIG.VOICE_MONGO_URI_3].map(x => String(x || "").trim()).filter(Boolean);
const VOICE_CONNS = VOICE_URIS.length ? VOICE_URIS.map((u, i) => {
    const c = mongoose.createConnection(u);
    c.on("connected", () => console.log("✅ MongoDB (التسجيلات الصوتية #" + (i + 1) + ") connected"));
    c.on("error", err => console.log("❌ MongoDB (التسجيلات الصوتية #" + (i + 1) + ") error:", err.message || err));
    return c;
}) : [mongoose.connection];

const EventSchema = new mongoose.Schema({
    kind: { type: String, default: "normal", index: true },     // normal | suspicious
    cat: { type: String, default: "other", index: true },       // join, leave, kick, ban, role, channel, message, bot, webhook, server, panel, everyone
    rule: { type: String, default: null },
    key: { type: String, default: null, index: true },
    title: String,
    details: String,
    severity: { type: String, default: "low" },                 // low | medium | high
    actorId: { type: String, default: null, index: true },
    actorTag: { type: String, default: null },
    targetId: { type: String, default: null },
    targetTag: { type: String, default: null },
    count: { type: Number, default: 1 },
    data: { type: mongoose.Schema.Types.Mixed, default: {} },
    remedy: { type: mongoose.Schema.Types.Mixed, default: null }, // { type, label, params }
    resolved: { type: Boolean, default: false },
    resolvedBy: String,
    resolvedAt: Date,
    createdAt: { type: Date, default: Date.now, index: true, expires: 60 * 60 * 24 * 60 },
    updatedAt: { type: Date, default: Date.now },
});
const Event = mongoose.model("CyberEvent", EventSchema);

const ImageSchema = new mongoose.Schema({
    eventId: { type: mongoose.Schema.Types.ObjectId, index: true },
    name: String,
    contentType: String,
    size: Number,
    data: Buffer,
    createdAt: { type: Date, default: Date.now, expires: 60 * 60 * 24 * 60 },
});
const EventImage = mongoose.model("CyberEventImage", ImageSchema);

// تتبّع آخر دخول للوحة (وقت الدخول وآخر نشاط، لحساب مدة الجلسة)
const MemberSchema = new mongoose.Schema({
    _id: String, // آيدي ديسكورد
    tag: String,
    avatar: String,
    lastLoginAt: Date,
    lastSeenAt: Date,
});
const PanelMember = mongoose.model("CyberPanelMember", MemberSchema);

// لقطة يومية لعدد الأعضاء (بدون انتهاء — حجمها صغير) + نقطة بداية الأسابيع + أرشيف الأسابيع المكتملة
const DailyStat = mongoose.model("CyberDailyStat", new mongoose.Schema({ _id: String, members: Number, updatedAt: Date }));
const MsgLog = mongoose.model("CyberMsgLog", new mongoose.Schema({
    _id: String, channelId: { type: String, index: true }, authorId: String, authorTag: String, content: String, att: Number,
    at: { type: Date, index: true, expires: 60 * 60 * 24 * 5 },   // نحتفظ بالنسخة 5 أيام فقط
}));
const StatMeta = mongoose.model("CyberStatMeta", new mongoose.Schema({ _id: String, value: String }));
// قائمة السب: الموقع (القائد/النائب) يديرها، والبوت يقرأها ويزيد العدّاد كل مرة تنقال الكلمة (نفس التعريف بملف البوت)
const ProfWord = mongoose.model("CyberProfWord", new mongoose.Schema({
    word: String, norm: { type: String, index: true }, enabled: { type: Boolean, default: true },
    addedById: String, addedByTag: String, addedByAvatar: String, addedAt: { type: Date, default: Date.now },
    count: { type: Number, default: 0 }, lastAt: Date, lastById: String, lastByTag: String, countSince: { type: Date, default: Date.now },
}));
// تطبيع الكلمة: يشيل التشكيل والتطويل ويوحّد الألف والياء والتاء المربوطة ويدمج الحروف المكررة (زقق = زق)
const profNorm = t => String(t || "").toLowerCase()
    .replace(/[\u064B-\u065F\u0670\u0640]/g, "").replace(/[أإآٱ]/g, "ا").replace(/ى/g, "ي").replace(/ة/g, "ه").replace(/ؤ/g, "و").replace(/ئ/g, "ي")
    .replace(/[^\p{L}\p{N}\s]/gu, " ").replace(/(.)\1+/gu, "$1").replace(/\s+/g, " ").trim();
const WeekArchive = mongoose.model("CyberWeekArchive", new mongoose.Schema({
    _id: Number, start: String, end: String, total: Number, resolved: Number, unresolved: Number,
    byRule: mongoose.Schema.Types.Mixed, days: mongoose.Schema.Types.Mixed, savedAt: Date,
}));

// ── جداول الربط بين الموقع والبوت (لازم تكون نفسها بالضبط في ملف البوت) ──
const Job = mongoose.model("CyberJob", new mongoose.Schema({
    type: String,
    params: { type: mongoose.Schema.Types.Mixed, default: {} },
    status: { type: String, default: "pending", index: true },   // pending | running | done | error
    result: mongoose.Schema.Types.Mixed,
    error: String, errStatus: Number,
    createdAt: { type: Date, default: Date.now, index: true, expires: 60 * 30 },
    startedAt: Date, doneAt: Date,
}, { minimize: false }));
// استفسار "ليش عطيت الرتبة": الموقع ينشئه، والبوت يرسله بالخاص ويستقبل الرد ويرسل القرار
const Inquiry = mongoose.model("CyberInquiry", new mongoose.Schema({
    eventId: { type: mongoose.Schema.Types.ObjectId, index: true },   // عملية الرتبة اللي انفتح عليها الاستفسار
    dmId: { type: String, index: true }, dmTag: String,                // العضو اللي يوصله السؤال (اللي أعطى الرتبة)
    subjectTag: String,                                                // اللي انعطى الرتبة
    about: String,                                                     // وصف العملية (من اللوق)
    senderId: String, senderTag: String, senderAvatar: String,         // اللي ضغط الزر من اللوحة
    status: { type: String, default: "sent", index: true },            // sent | replied | covenant | investigation
    reason: String, repliedAt: Date,
    decidedBy: String, decidedById: String, decidedAvatar: String, decidedAt: Date,
    createdAt: { type: Date, default: Date.now, expires: 60 * 60 * 24 * 60 },
}));
const Access = mongoose.model("CyberAccess", new mongoose.Schema({ _id: String, level: { type: String, default: null }, updatedAt: Date }));
const Watch = mongoose.model("CyberWatch", new mongoose.Schema({
    _id: String, tag: String, avatar: String, addedById: String, addedByTag: String, addedAt: { type: Date, default: Date.now },
    lastActiveAt: Date, inactAlertAt: Date, note: String,
}));
const WatchReq = mongoose.model("CyberWatchReq", new mongoose.Schema({
    userId: { type: String, index: true }, userTag: String, userAvatar: String, byId: String, byTag: String,
    status: { type: String, default: "pending", index: true }, decidedBy: String,
    createdAt: { type: Date, default: Date.now, expires: 60 * 60 * 24 * 30 },
}));
// تسجيل الروم الصوتي: البوت يكتب الجلسات والقطع الصوتية، والموقع يقرأها (نفس التعريف بالضبط بملف البوت)
function vdbModels(conn) {
    const Sess = conn.model("CyberVoiceSess", new mongoose.Schema({
        sid: { type: String, unique: true }, chId: String, chName: String,
        startedAt: Date, endedAt: { type: Date, default: null }, lastAt: Date,
        mime: { type: String, default: "audio/ogg; codecs=opus" },
        chunks: { type: Number, default: 0 }, bytes: { type: Number, default: 0 },
        stays: { type: [mongoose.Schema.Types.Mixed], default: [] },
        speech: { type: [mongoose.Schema.Types.Mixed], default: [] }, speechN: { type: Number, default: 0 },
        mutes: { type: [mongoose.Schema.Types.Mixed], default: [] },
        pkts: { type: Number, default: 0 }, decErr: { type: String, default: null },
        dbg: { type: String, default: null }, dep: { type: String, default: null },
        tracks: { type: mongoose.Schema.Types.Mixed, default: {} },
        createdAt: { type: Date, default: Date.now, expires: 60 * 60 * 24 * 30 },
    }, { minimize: false }));
    const ChunkSchema = new mongoose.Schema({
        sid: String, uid: { type: String, default: null }, seq: Number, data: Buffer,
        createdAt: { type: Date, default: Date.now, expires: 60 * 60 * 24 * 30 },
    });
    ChunkSchema.index({ sid: 1, seq: 1 });
    ChunkSchema.index({ sid: 1, uid: 1, seq: 1 });
    const Chunk = conn.model("CyberVoiceChunk", ChunkSchema);
    // ⚡ قناة البث المباشر (نفس جدول البوت): قطع صغيرة كل 60ms تنحذف تلقائياً بعد دقيقة
    const Live = conn.model("CyberLiveChunk", (() => {
        const sc = new mongoose.Schema({ sid: String, seq: Number, data: Buffer, createdAt: { type: Date, default: Date.now, expires: 60 } }, { minimize: false });
        sc.index({ sid: 1, seq: 1 });
        return sc;
    })());
    return { Sess, Chunk, Live };
}
const VDBS = VOICE_CONNS.map((conn, i) => ({ i, conn, ...vdbModels(conn) }));
const vdbSidMap = new Map();   // sid → رقم القاعدة اللي فيها الجلسة (كاش)
// يدوّر على الجلسة بكل القواعد (الجلسة كلها بقاعدة وحدة) ويرجع { d, db }
async function vFindSess(sid, select, extra) {
    const order = [];
    const hit = vdbSidMap.get(sid);
    if (hit != null && VDBS[hit]) order.push(VDBS[hit]);
    for (const db of VDBS) if (!order.includes(db)) order.push(db);
    for (const db of order) {
        try {
            let q = db.Sess.findOne({ sid, ...(extra || {}) });
            if (select) q = q.select(select);
            const d = await q.lean();
            if (d) { vdbSidMap.set(sid, db.i); if (vdbSidMap.size > 500) vdbSidMap.delete(vdbSidMap.keys().next().value); return { d, db }; }
        } catch (e) { /* قاعدة ما ردت — نكمل على اللي بعدها */ }
    }
    return null;
}
// قائمة من كل القواعد مدموجة (مرتبة بالأحدث)
async function vListSess(filter, select, limit) {
    const parts = await Promise.all(VDBS.map(db => db.Sess.find(filter).sort({ startedAt: -1 }).limit(limit).select(select).lean().then(r => { r.forEach(x => vdbSidMap.set(x.sid, db.i)); return r; }).catch(() => [])));
    return parts.flat().sort((a, b) => new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime()).slice(0, limit);
}
// القاعدة الفعّالة حالياً (اللي البوت يكتب فيها) — البوت يحفظها بالقاعدة الرئيسية
let vdbActiveCache = { i: 0, t: 0 };
async function vdbActive() {
    if (Date.now() - vdbActiveCache.t < 20000) return VDBS[vdbActiveCache.i];
    let i = 0;
    try { const st = await StatMeta.findById("voiceDbState").lean(); if (st && st.value) { const o = JSON.parse(st.value); if (Number.isInteger(o.active) && VDBS[o.active]) i = o.active; } } catch {}
    vdbActiveCache = { i, t: Date.now() };
    return VDBS[i];
}
const binBin = x => { if (Buffer.isBuffer(x)) return x; if (x && x.buffer) { const b = Buffer.from(x.buffer); return typeof x.position === "number" && x.position < b.length ? b.subarray(0, x.position) : b; } return Buffer.from(x || []); };

// إشعارات القيادة (من عضو عن عملية مشبوهة، أو من مسؤول الأفراد عن عضو) — تظهر منبثقة للقائد والنائب وتوصلهم بالخاص
// مهام القيادة للأعضاء (العداد يبدأ من لحظة ما العضو يضغط «استلمت المهمة»)
const Task = mongoose.model("CyberTask", new mongoose.Schema({
    assignerId: String, assignerTag: String, assignerAvatar: String,
    targetId: { type: String, index: true }, targetTag: String,
    text: String, minutes: Number,
    status: { type: String, default: "pending", index: true },   // pending | active | done | cancelled
    ackAt: Date, dueAt: Date, doneAt: Date, cancelledBy: String,
    overdueNotified: { type: Boolean, default: false },
    createdAt: { type: Date, default: Date.now, index: true, expires: 60 * 60 * 24 * 30 },
}));
const Notice = mongoose.model("CyberNotice", new mongoose.Schema({
    type: String,                                   // op | member
    eventId: String, eventTitle: String, eventDetails: String,
    subjectId: String, subjectTag: String, reason: String,
    rule: String, allowedBy: { type: String, default: null }, allowedByTag: String, allowedAt: Date,   // السماح للعضو بالتعامل مع حالة «حساب جديد»
    senderId: String, senderTag: String, senderAvatar: String,
    recipients: { type: [String], index: true }, seenBy: { type: [String], default: [] },
    dm: { type: mongoose.Schema.Types.Mixed, default: {} },
    createdAt: { type: Date, default: Date.now, index: true, expires: 60 * 60 * 24 * 30 },
}, { minimize: false }));

// ── بث فوري للوحة (Server-Sent Events) — بدون أي تحديث كامل للصفحة ──
const sseClients = new Set();
function broadcastChanged(extra) {
    const line = "event: changed\ndata: " + JSON.stringify(extra || {}) + "\n\n";
    for (const res of sseClients) { try { res.write(line); } catch { sseClients.delete(res); } }
}

// ══════════════════════════════════════════════════════════════════════════
// 3) الصلاحيات (أسماء عربية + تصنيف الخطورة)
// ══════════════════════════════════════════════════════════════════════════
const P = PermissionFlagsBits;
const PERM_AR = {
    Administrator: "مدير (كل الصلاحيات)", ManageGuild: "إدارة السيرفر", ManageRoles: "إدارة الرتب", ManageChannels: "إدارة القنوات",
    KickMembers: "طرد الأعضاء", BanMembers: "حظر الأعضاء", ManageWebhooks: "إدارة الويبهوكس", MentionEveryone: "منشن @everyone",
    ManageMessages: "إدارة الرسائل", ModerateMembers: "تقييد الأعضاء (تايم أوت)", ViewAuditLog: "عرض سجل التدقيق",
    ManageNicknames: "إدارة الألقاب", MuteMembers: "كتم الأعضاء", DeafenMembers: "تصميم الأعضاء", MoveMembers: "نقل الأعضاء",
    ManageGuildExpressions: "إدارة الإيموجي والملصقات", ManageEvents: "إدارة الفعاليات", ManageThreads: "إدارة الثريدات",
    CreateInstantInvite: "إنشاء دعوات", ViewChannel: "رؤية القناة", SendMessages: "إرسال الرسائل", SendMessagesInThreads: "الإرسال في الثريدات",
    CreatePublicThreads: "إنشاء ثريدات عامة", CreatePrivateThreads: "إنشاء ثريدات خاصة", EmbedLinks: "تضمين الروابط", AttachFiles: "إرفاق الملفات",
    AddReactions: "إضافة تفاعلات", UseExternalEmojis: "إيموجي خارجي", UseExternalStickers: "ملصقات خارجية", ReadMessageHistory: "قراءة سجل الرسائل",
    SendTTSMessages: "رسائل TTS", UseApplicationCommands: "أوامر التطبيقات", SendPolls: "إنشاء استطلاعات", SendVoiceMessages: "رسائل صوتية",
    Connect: "الاتصال بالصوت", Speak: "التحدث", Stream: "البث", UseVAD: "كشف الصوت", PrioritySpeaker: "أولوية التحدث",
    UseEmbeddedActivities: "الأنشطة", UseSoundboard: "لوحة الأصوات", RequestToSpeak: "طلب التحدث", ChangeNickname: "تغيير اللقب",
    ViewGuildInsights: "إحصائيات السيرفر", CreateGuildExpressions: "إنشاء إيموجي", CreateEvents: "إنشاء فعاليات",
};
// أسماء ناقصة كانت تطلع بالإنجليزي — الحين كلها عربي
Object.assign(PERM_AR, {
    UseExternalSounds: "أصوات خارجية", UseExternalApps: "تطبيقات خارجية", PinMessages: "تثبيت الرسائل", BypassSlowmode: "تجاوز الوضع البطيء",
    SetVoiceChannelStatus: "تعيين حالة الروم الصوتي", ViewCreatorMonetizationAnalytics: "تحليلات أرباح المنشئ",
});
// الاسم الأصلي في ديسكورد (يظهر جنب العربي كملاحظة رمادية)
const PERM_EN = {
    CreateInstantInvite: "Create Invite", KickMembers: "Kick Members", BanMembers: "Ban Members", Administrator: "Administrator",
    ManageChannels: "Manage Channels", ManageGuild: "Manage Server", AddReactions: "Add Reactions", ViewAuditLog: "View Audit Log",
    PrioritySpeaker: "Priority Speaker", Stream: "Video", ViewChannel: "View Channels", SendMessages: "Send Messages",
    SendTTSMessages: "Send Text-to-Speech Messages", ManageMessages: "Manage Messages", EmbedLinks: "Embed Links", AttachFiles: "Attach Files",
    ReadMessageHistory: "Read Message History", MentionEveryone: "Mention @everyone, @here, and All Roles", UseExternalEmojis: "Use External Emoji",
    ViewGuildInsights: "View Server Insights", Connect: "Connect", Speak: "Speak", MuteMembers: "Mute Members", DeafenMembers: "Deafen Members",
    MoveMembers: "Move Members", UseVAD: "Use Voice Activity", ChangeNickname: "Change Nickname", ManageNicknames: "Manage Nicknames",
    ManageRoles: "Manage Roles", ManageWebhooks: "Manage Webhooks", ManageGuildExpressions: "Manage Expressions",
    UseApplicationCommands: "Use Application Commands", RequestToSpeak: "Request to Speak", ManageEvents: "Manage Events",
    ManageThreads: "Manage Threads", CreatePublicThreads: "Create Public Threads", CreatePrivateThreads: "Create Private Threads",
    UseExternalStickers: "Use External Stickers", SendMessagesInThreads: "Send Messages in Threads", UseEmbeddedActivities: "Use Activities",
    ModerateMembers: "Timeout Members", ViewCreatorMonetizationAnalytics: "View Creator Monetization Analytics", UseSoundboard: "Use Soundboard",
    CreateGuildExpressions: "Create Expressions", CreateEvents: "Create Events", UseExternalSounds: "Use External Sounds",
    SendVoiceMessages: "Send Voice Messages", SendPolls: "Create Polls", UseExternalApps: "Use External Apps", PinMessages: "Pin Messages",
    BypassSlowmode: "Bypass Slowmode", SetVoiceChannelStatus: "Set Voice Channel Status",
};
const enOf = k => PERM_EN[k] || k.replace(/([a-z])([A-Z])/g, "$1 $2");
const CRITICAL = ["Administrator", "ManageGuild", "ManageRoles", "ManageChannels", "ManageWebhooks", "BanMembers", "KickMembers"].filter(n => P[n]);
const HIGH = ["MentionEveryone", "ManageMessages", "ModerateMembers", "ViewAuditLog", "ManageNicknames", "MuteMembers", "DeafenMembers", "MoveMembers", "ManageGuildExpressions", "ManageThreads", "ManageEvents"].filter(n => P[n]);
const DANGER_LEVEL = {}; CRITICAL.forEach(n => DANGER_LEVEL[n] = "critical"); HIGH.forEach(n => DANGER_LEVEL[n] = "high");
const isDanger = n => !!DANGER_LEVEL[n];
const ROLE_PERMS = Object.keys(P);
const CHANNEL_PERMS = ["CreateInstantInvite", "ManageChannels", "ManageRoles", "ManageWebhooks", "ViewChannel", "SendMessages", "SendMessagesInThreads",
    "CreatePublicThreads", "CreatePrivateThreads", "EmbedLinks", "AttachFiles", "AddReactions", "UseExternalEmojis", "UseExternalStickers", "MentionEveryone",
    "ManageMessages", "ManageThreads", "ReadMessageHistory", "SendTTSMessages", "UseApplicationCommands", "SendPolls", "SendVoiceMessages", "Connect", "Speak",
    "Stream", "UseVAD", "PrioritySpeaker", "MuteMembers", "DeafenMembers", "MoveMembers", "UseEmbeddedActivities", "UseSoundboard", "RequestToSpeak", "ManageEvents"].filter(n => P[n]);
const permMeta = list => list.map(k => ({ k, ar: PERM_AR[k] || enOf(k), en: enOf(k), danger: DANGER_LEVEL[k] || null }))
    .sort((a, b) => (b.danger ? 1 : 0) - (a.danger ? 1 : 0));

// ══════════════════════════════════════════════════════════════════════════
// 4) أدوات الموقع (بدل البوت: كل شي يجي من القاعدة)
// ══════════════════════════════════════════════════════════════════════════
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function logEvent(o) {
    try { const ev = await Event.create({ ...o, updatedAt: new Date() }); broadcastChanged(); return ev; }
    catch (e) { console.error("logEvent:", e.message); }
}
const LOGCAT = (o) => logEvent({ kind: "normal", severity: "low", ...o });

// البوت يكتب نبضة كل 30 ثانية — إذا انقطعت يعني البوت طافي
const readLastAlive = async () => { const m = await StatMeta.findById("lastAlive").lean(); return m ? Number(m.value) || 0 : 0; };
async function botAlive() { return Date.now() - (await readLastAlive()) < 100000; }

// يرسل طلب للبوت عن طريق القاعدة وينتظر النتيجة
async function callBot(type, params, timeoutMs) {
    if (!(await botAlive())) { const e = new Error("البوت غير متصل حالياً — تأكد إنه شغّال على استضافته"); e.status = 503; throw e; }
    const job = await Job.create({ type, params: params || {}, status: "pending" });
    const t0 = Date.now(), limit = timeoutMs || 25000;
    while (Date.now() - t0 < limit) {
        await sleep(300);
        const j = await Job.findById(job._id).lean();
        if (!j) break;
        if (j.status === "done") return j.result;
        if (j.status === "error") { const e = new Error(j.error || "فشل التنفيذ"); e.status = j.errStatus || 500; throw e; }
    }
    await Job.deleteOne({ _id: job._id, status: "pending" }).catch(() => {});
    const e = new Error("البوت ما رد بالوقت المناسب — حاول مرة ثانية"); e.status = 504; throw e;
}

// طلبات صفحة «بوت تسجيل الرومات» تمر بجدول خاص (CyberRecJob) — ما يلقطها أي بوت قديم، بس البوت الجديد
const RecJob = mongoose.model("CyberRecJob", new mongoose.Schema({
    type: String,
    params: { type: mongoose.Schema.Types.Mixed, default: {} },
    status: { type: String, default: "pending", index: true },
    result: mongoose.Schema.Types.Mixed,
    error: String, errStatus: Number,
    createdAt: { type: Date, default: Date.now, index: true, expires: 60 * 30 },
    startedAt: Date, doneAt: Date,
}, { minimize: false }));
async function callRecBot(type, params, timeoutMs) {
    if (!(await botAlive())) { const e = new Error("البوت غير متصل حالياً — تأكد إنه شغّال على استضافته"); e.status = 503; throw e; }
    const job = await RecJob.create({ type, params: params || {}, status: "pending" });
    const t0 = Date.now(), limit = timeoutMs || 25000;
    while (Date.now() - t0 < limit) {
        await sleep(300);
        const j = await RecJob.findById(job._id).lean();
        if (!j) break;
        if (j.status === "done") return j.result;
        if (j.status === "error") { const e = new Error(j.error || "فشل التنفيذ"); e.status = j.errStatus || 500; throw e; }
    }
    await RecJob.deleteOne({ _id: job._id, status: "pending" }).catch(() => {});
    const e = new Error("البوت ما رد — تأكد إن ملف البوت الجديد (app.js) هو اللي شغّال على الاستضافة وأعد تشغيله"); e.status = 504; throw e;
}

let presenceCache = { v: true, t: 0 };
async function getPresence() {
    if (Date.now() - presenceCache.t < 30000) return presenceCache.v;
    const m = await StatMeta.findById("presence").lean();
    presenceCache = { v: !m || m.value !== "0", t: Date.now() };
    return presenceCache.v;
}
// آخر عدد أعضاء سجّله البوت (يتحدّث مع كل دخول/خروج)
async function liveMembers() { const d = await DailyStat.findOne().sort({ _id: -1 }).lean(); return d ? d.members : null; }

// ══════════════════════════════════════════════════════════════════════════
// 5) الموقع (Express) — تسجيل دخول ديسكورد + حماية بالرتبة
// ══════════════════════════════════════════════════════════════════════════
const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "1mb" }));
app.use(session({
    secret: CONFIG.SESSION_SECRET, resave: false, saveUninitialized: false,
    cookie: { maxAge: 7 * 864e5, httpOnly: true, sameSite: "lax", secure: "auto" },
}));
// ── أي تعديل (POST/PUT/DELETE) ينجح من أي شخص → يتحدّث الموقع عند كل المتصلين بدون ريفرش ──
app.use("/api", (req, res, next) => {
    if (req.method === "GET" || req.method === "HEAD" || req.method === "OPTIONS") return next();
    if (/\/notices\/[^/]+\/seen$/.test(req.path)) return next();
    if (/^\/rec\/talk\//.test(req.path)) return next();   // صوت التحدث (طلبات كثيرة) — لا نبثّ تحديث للجميع
    const by = req.session && req.session.user ? req.session.user.id : null;
    res.on("finish", () => { if (res.statusCode < 400) setTimeout(() => broadcastChanged({ src: "user", by }), 250); });
    next();
});
const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(e => { console.error("❌", req.method, req.path, e.message); if (!res.headersSent) res.status(e.status || 500).json({ error: e.message || "صار خطأ بالسيرفر" }); });

// الصلاحية تجي من جدول CyberAccess اللي البوت يحدّثه لحظياً من رتب ديسكورد
const roleCheck = new Map();

// ── رتبة «مسؤول أفراد الأمن السيبراني»: زي العضو العادي + صفحة الأعضاء (عرض فقط) ──
// الموقع يسأل البوت عن اللي معهم الرتبة (بنفس أمر "role_members" الموجود) ويحدّث القائمة كل 20 ثانية
const MGR_ROLE_ID = "1563654738803949708";
let mgrSet = new Set(), mgrAt = 0, mgrBusy = null;
const effLevel = (uid, base) => base === "full" ? "full" : (mgrSet.has(uid) ? "mgr" : (base || null));
let mgrAltAt = 0;
async function refreshMgr(maxAge, forceAlt) {
    if (mgrBusy) return mgrBusy;
    if (Date.now() - mgrAt < (maxAge == null ? 20000 : maxAge)) return;
    mgrBusy = (async () => {
        try {
            if (!(await botAlive())) return;
            let next = null;
            try {
                const r = await callBot("role_members", { id: MGR_ROLE_ID }, 30000);
                next = new Set(((r && r.members) || []).filter(m => m && !m.bot).map(m => String(m.id || m.uid || "")).filter(Boolean));
            } catch (e) { console.error("refreshMgr role_members:", e.message); }
            // احتياط: لو ما رجع أحد نسأل عن كل الأعضاء ورتبهم (أثقل، فنكرره كل 5 دقايق بس — أو فوراً وقت تسجيل الدخول)
            if ((!next || !next.size) && (forceAlt || Date.now() - mgrAltAt > 300000)) {
                mgrAltAt = Date.now();
                try {
                    const pm = await callBot("perm_members", {}, 60000);
                    const alt = new Set(((pm && pm.members) || []).filter(m => m && !m.bot && Array.isArray(m.roles) && m.roles.includes(MGR_ROLE_ID)).map(m => String(m.id)));
                    if (alt.size || !next) next = alt;
                } catch (e) { console.error("refreshMgr perm_members:", e.message); }
            }
            if (!next) return;   // فشل الطلبين — نبقي القائمة القديمة
            const changed = [];
            for (const id of next) if (!mgrSet.has(id)) changed.push(id);
            for (const id of mgrSet) if (!next.has(id)) changed.push(id);
            if (changed.length) console.log("🗂️ مسؤولو أفراد الأمن السيبراني:", next.size);
            mgrSet = next; mgrAt = Date.now();
            for (const id of changed) { roleCheck.delete(id); applyAccess(id, accessSeen.has(id) ? accessSeen.get(id) : null); }
        } catch (e) { console.error("refreshMgr:", e.message); }
        finally { mgrBusy = null; }
    })();
    return mgrBusy;
}
async function stillAuthorized(uid) {
    const c = roleCheck.get(uid);
    if (c && Date.now() - c.t < 10000) return c;
    let level = null; // 'full' | 'view' | null
    try { const d = await Access.findById(uid).lean(); level = d && d.level ? d.level : null; } catch { level = null; }
    level = effLevel(uid, level);   // full | mgr | view | null
    const res = { ok: !!level, level };
    roleCheck.set(uid, { ...res, t: Date.now() });
    return res;
}
// يرسل حدث فوري لكل صفحات هذا الشخص المفتوحة (فصل أو تغيّر صلاحيته)
function pushToUser(uid, event, data) {
    const line = "event: " + event + "\ndata: " + JSON.stringify(data || {}) + "\n\n";
    for (const res of sseClients) { if (res._uid === uid) { try { res.write(line); } catch { sseClients.delete(res); } } }
}
function applyAccess(uid, level) {
    const eff = effLevel(uid, level);
    roleCheck.set(uid, { ok: !!eff, level: eff, t: Date.now() });
    if (eff) pushToUser(uid, "access", { level: eff }); else pushToUser(uid, "dismissed");
}
const seenThrottle = new Map();
const auth = wrap(async (req, res, next) => {
    const u = req.session.user;
    if (!u) return res.status(401).json({ error: "سجّل دخولك" });
    const r = await stillAuthorized(u.id);
    if (!r.ok) { req.session.destroy(() => {}); return res.status(401).json({ error: "تم سحب صلاحيتك" }); }
    req.session.user.level = r.level;
    const last = seenThrottle.get(u.id) || 0;
    if (Date.now() - last > 30000) {
        seenThrottle.set(u.id, Date.now());
        PanelMember.updateOne({ _id: u.id }, { $set: { lastSeenAt: new Date() } }).catch(() => {});
    }
    next();
});
const canMembers = wrap(async (req, res, next) => {
    const lv = req.session.user.level;
    if (lv !== "full" && lv !== "mgr") return res.status(403).json({ error: "هذي الصفحة للقائد والنائب ومسؤول الأفراد فقط" });
    next();
});
const full = wrap(async (req, res, next) => {
    if (req.session.user.level !== "full") return res.status(403).json({ error: "هذا الإجراء يحتاج صلاحية القائد أو النائب" });
    next();
});

// state موقّع بالسر: يشتغل حتى لو الجلسة انمسحت (ريستارت الاستضافة) أو المتصفح ما حفظ الكوكي
const oauthSign = t => crypto.createHmac("sha256", String(CONFIG.SESSION_SECRET)).update(t).digest("hex").slice(0, 32);
function makeState() { const n = crypto.randomBytes(8).toString("hex") + "." + Date.now().toString(36); return n + "." + oauthSign(n); }
function checkState(st) {
    const p = String(st || "").split(".");
    if (p.length !== 3) return false;
    const a = Buffer.from(oauthSign(p[0] + "." + p[1])), b = Buffer.from(p[2]);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
    const ts = parseInt(p[1], 36), now = Date.now();
    return ts <= now + 60000 && now - ts < 15 * 60 * 1000;
}
const OAUTH_UA = "DiscordBot (https://discord.com, 1.0)";
async function oauthFetch(kind, url, opt) {
    for (let i = 0; i < 3; i++) {
        let r, txt;
        try { r = await fetch(url.replace("https://discord.com/api", CONFIG.DISCORD_API_BASE), { ...opt, headers: { Accept: "application/json", "User-Agent": OAUTH_UA, ...(CONFIG.DISCORD_PROXY_KEY ? { "x-proxy-key": CONFIG.DISCORD_PROXY_KEY } : {}), ...(opt.headers || {}) } }); txt = await r.text(); }
        catch (e) { console.error("❌ OAuth " + kind + " شبكة:", e.message); if (i < 2) { await sleep(800); continue; } throw new Error(kind + "_network"); }
        let j = {}; try { j = JSON.parse(txt); } catch { }
        const ra = Number(j.retry_after || r.headers.get("retry-after") || 0);
        const html = /html/i.test(r.headers.get("content-type") || "") || /cloudflare|1015|banned/i.test(String(txt).slice(0, 400));
        if (r.status === 429) console.error("⚠️ 429 من ديسكورد (" + kind + "): retry_after=" + ra + "s —", html ? "حظر Cloudflare على عنوان الاستضافة" : "حد طلبات عادي");
        if (r.status === 429 && !html && i < 2 && ra > 0 && ra <= 3) { await sleep(Math.ceil(ra * 1000) + 200); continue; }   // ما نكرر الطلب لو الانتظار طويل (التكرار يطوّل الحظر)
        if (!r.ok) { console.error("❌ OAuth " + kind + ":", r.status, String(txt).slice(0, 200)); throw new Error(kind + "_" + r.status + (r.status === 429 ? (html ? "_cf" : "_r" + Math.ceil(ra)) : (j.error ? "_" + String(j.error).replace(/[^a-z_]/gi, "") : ""))); }
        return j;
    }
}
app.get("/auth/discord", (req, res) => {
    const state = makeState();
    req.session.oauthState = state;
    const q = new URLSearchParams({ client_id: CONFIG.DISCORD_CLIENT_ID, redirect_uri: CONFIG.DISCORD_CALLBACK_URL, response_type: "code", scope: "identify", state });
    req.session.save(() => res.redirect("https://discord.com/oauth2/authorize?" + q));
});

app.get("/auth/discord/callback", wrap(async (req, res) => {
    const { code, state } = req.query;
    const fail = (c) => { console.error("❌ تسجيل الدخول فشل:", c); return res.redirect("/?err=" + encodeURIComponent(c)); };
    if (req.query.error) return fail("discord_" + String(req.query.error).replace(/[^a-z_]/gi, "").slice(0, 30));
    if (!code || !state) return fail("no_code");
    if (!(state === req.session.oauthState || checkState(state))) return fail("state");
    delete req.session.oauthState;
    let tok, u;
    try {
        tok = await oauthFetch("token", "https://discord.com/api/oauth2/token", {
            method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({ client_id: CONFIG.DISCORD_CLIENT_ID, client_secret: CONFIG.DISCORD_CLIENT_SECRET, grant_type: "authorization_code", code: String(code), redirect_uri: CONFIG.DISCORD_CALLBACK_URL }),
        });
        u = await oauthFetch("user", "https://discord.com/api/users/@me", { headers: { Authorization: "Bearer " + tok.access_token } });
    } catch (e) { return fail(e.message); }
    if (!u || !u.id) return fail("user_empty");
    roleCheck.delete(u.id);
    await Promise.race([refreshMgr(5000, true), sleep(15000)]).catch(() => {});   // نتأكد من رتبة مسؤول الأفراد قبل الدخول
    const r0 = await stillAuthorized(u.id);
    const allowed = r0.ok;
    if (!allowed) {
        await LOGCAT({ cat: "panel", severity: "medium", title: "محاولة دخول مرفوضة للوحة", details: "ما معه رتبة الأمن السيبراني", actorId: u.id, actorTag: u.username, data: { act: "panel_denied" } });
        req.session.denied = true;
        return req.session.save(() => res.redirect("/?denied=1"));
    }
    const avatar = u.avatar ? "https://cdn.discordapp.com/avatars/" + u.id + "/" + u.avatar + ".png?size=64" : "https://cdn.discordapp.com/embed/avatars/0.png";
    req.session.user = { id: u.id, tag: u.global_name || u.username, level: r0.level, avatar };
    delete req.session.denied;
    const now = new Date();
    await PanelMember.findByIdAndUpdate(u.id, { _id: u.id, tag: u.global_name || u.username, avatar, lastLoginAt: now, lastSeenAt: now }, { upsert: true }).catch(() => {});
    await LOGCAT({ cat: "panel", title: "تسجيل دخول للوحة", details: "", actorId: u.id, actorTag: u.username, data: { act: "panel_login" } });
    req.session.save(() => res.redirect("/"));
}));
app.get("/auth/logout", (req, res) => req.session.destroy(() => res.redirect("/")));


// ── API: من أنا ──
const REC_ADMIN_ID = "1003511814140743825";   // الوحيد اللي تظهر له صفحة «بوت تسجيل الرومات»
const recAdmin = wrap(async (req, res, next) => {
    if (req.session.user.id !== REC_ADMIN_ID) return res.status(403).json({ error: "هذي الصفحة مخصّصة لصاحبها فقط" });
    next();
});
// 🎤 التحدث بالروم: القائد + النائب (level = full) + صاحب الصفحة — مو شخص واحد فقط
const canTalkUser = u => !!u && (u.id === REC_ADMIN_ID || u.level === "full");
const talkOnly = wrap(async (req, res, next) => {
    if (!canTalkUser(req.session.user)) return res.status(403).json({ error: "التحدث للقائد والنائب فقط" });
    next();
});
// ── حذف عملية من اللوق نهائيًا: لقائد الأمن السيبراني فقط، بدون ما ينسجّل أنه حذف ──
const LOG_DELETE_ID = "1003511814140743825";
app.delete("/api/events/:id", auth, wrap(async (req, res) => {
    if (req.session.user.id !== LOG_DELETE_ID) return res.status(403).json({ error: "ما عندك صلاحية حذف العمليات" });
    const id = String(req.params.id || "");
    if (!/^[a-f0-9]{24}$/i.test(id)) return res.status(400).json({ error: "عملية غير صحيحة" });
    const r = await Event.deleteOne({ _id: id });
    await EventImage.deleteMany({ eventId: id }).catch(() => {});      // صور المرفقات المحذوفة التابعة للعملية
    const line = "event: evdeleted\ndata: " + JSON.stringify({ id }) + "\n\n";   // يختفي من عند الجميع فورًا
    for (const c of sseClients) { try { c.write(line); } catch { sseClients.delete(c); } }
    res.json({ ok: true, deleted: r.deletedCount || 0 });
}));
app.get("/api/me", auth, wrap(async (req, res) => {
    const openOp = req.session.openOp || null;
    if (openOp) delete req.session.openOp;
    let allowInfo = null;
    if (req.session.openAllow) {
        const aid = req.session.openAllow; delete req.session.openAllow;
        if (req.session.user.level === "full" && mongoose.isValidObjectId(aid)) {
            const n = await Notice.findById(aid).lean().catch(() => null);
            if (n && n.type === "op" && n.rule === "new_account" && (n.recipients || []).includes(req.session.user.id)) allowInfo = { id: String(n._id), senderTag: n.senderTag, subjectTag: n.subjectTag || "—", allowed: !!n.allowedBy };
        }
    }
    res.json({ user: req.session.user, presence: await getPresence(), recAdmin: req.session.user.id === REC_ADMIN_ID, canTalk: canTalkUser(req.session.user), danger: req.session.user.id === DANGER_ID, logDel: req.session.user.id === LOG_DELETE_ID, openOp, allowInfo });
}));

// ── بث فوري (SSE): يخبر الموقع إنه فيه تحديث جديد باللوق، بدون أي ريفرش للصفحة ──
app.get("/api/events/stream", wrap(async (req, res) => {
    const u = req.session.user;
    if (!u) return res.status(401).end();
    const r = await stillAuthorized(u.id);
    if (!r.ok) return res.status(401).end();
    res.set({ "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache, no-transform", Connection: "keep-alive", "X-Accel-Buffering": "no" });
    res.flushHeaders?.();
    res.write("retry: 3000\n\n");
    res._uid = u.id;
    sseClients.add(res);
    const hb = setInterval(() => { try { res.write(": ping\n\n"); } catch { } }, 25000);
    req.on("close", () => { clearInterval(hb); sseClients.delete(res); });
}));

// ── API: صورة مرفق محذوف (بيانات ثنائية حقيقية — بدون base64) ──
app.get("/api/images/:id", auth, wrap(async (req, res) => {
    const img = await EventImage.findById(req.params.id).lean();
    if (!img) return res.status(404).end();
    res.set({ "Content-Type": img.contentType || "image/png", "Cache-Control": "private, max-age=86400" });
    const bin = Buffer.isBuffer(img.data) ? img.data : Buffer.from(img.data?.buffer || img.data || []);
    res.send(bin);
}));

// ── تسجيل الروم الصوتي: بيانات الجلسة + الصوت (لكل أعضاء اللوحة) ──
// ══════════════════════════════════════════════════════════════════════════
// Ogg Opus — قراءة وإعادة بناء الصوت (يصلّح التقديم/التأخير بالمشغّل + يغذّي البث المباشر)
// ملف الصوت يجي من قطع متلصّقة (ممكن فيها أكثر من ستريم)، المتصفح ما يقدر يقدّم فيها بدقة،
// فنقرأ الحزم الصوتية ونعيد بناءها كستريم واحد نظيف بأوقات صحيحة.
// ══════════════════════════════════════════════════════════════════════════
const OGG_CRC = (() => {
    const t = new Uint32Array(256);
    for (let i = 0; i < 256; i++) { let r = (i << 24) >>> 0; for (let j = 0; j < 8; j++) r = (r & 0x80000000) ? (((r << 1) ^ 0x04C11DB7) >>> 0) : ((r << 1) >>> 0); t[i] = r; }
    return t;
})();
function oggCrc(b) { let c = 0; for (let i = 0; i < b.length; i++) c = (((c << 8) >>> 0) ^ OGG_CRC[((c >>> 24) ^ b[i]) & 0xFF]) >>> 0; return c >>> 0; }
const SILENCE_PKT = Buffer.from([0xf8, 0xff, 0xfe]);            // حزمة صمت 20ms
const binOf = x => Buffer.isBuffer(x) ? x : Buffer.from((x && x.buffer) || x || []);
// عدد عيّنات (48kHz) داخل حزمة Opus من أول بايت فيها
function opusSamples(p) {
    if (!p || !p.length) return 0;
    const cfg = p[0] >> 3, c = p[0] & 3;
    const fs = cfg < 12 ? [480, 960, 1920, 2880][cfg & 3] : cfg < 16 ? ((cfg & 1) ? 960 : 480) : [120, 240, 480, 960][cfg & 3];
    let n = 1;
    if (c === 1 || c === 2) n = 2;
    else if (c === 3) { if (p.length < 2) return 0; n = p[1] & 0x3F; }
    return fs * n;
}
const isTag = (p, s) => p.length >= 8 && p.toString("latin1", 0, 8) === s;
class OggOpusReader {
    constructor() { this.buf = Buffer.alloc(0); this.cont = null; this.head = null; }
    // يستقبل بايتات (ممكن تنقطع بنص صفحة) ويرجّع الحزم الصوتية الكاملة فقط
    push(chunk) {
        chunk = binOf(chunk);
        this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
        const b = this.buf, out = [];
        let pos = 0;
        for (;;) {
            if (b.length - pos < 27) break;
            if (b.readUInt32BE(pos) !== 0x4F676753) {                     // مو بداية صفحة — نبحث عن اللي بعدها
                const i = b.indexOf("OggS", pos + 1, "latin1");
                if (i < 0) { pos = Math.max(pos, b.length - 3); break; }
                pos = i; this.cont = null; continue;
            }
            const nseg = b[pos + 26];
            if (b.length - pos < 27 + nseg) break;
            let body = 0; for (let i = 0; i < nseg; i++) body += b[pos + 27 + i];
            if (b.length - pos < 27 + nseg + body) break;
            const flags = b[pos + 5];
            let off = pos + 27 + nseg;
            let part = (flags & 1) ? this.cont : null;
            let skip = !!(flags & 1) && !this.cont;                       // بداية الحزمة ضايعة — نتجاوزها
            this.cont = null;
            for (let i = 0; i < nseg; i++) {
                const l = b[pos + 27 + i];
                if (!skip) part = part ? Buffer.concat([part, b.subarray(off, off + l)]) : Buffer.from(b.subarray(off, off + l));
                off += l;
                if (l < 255) {
                    if (!skip && part && part.length) {
                        if (isTag(part, "OpusHead")) { if (!this.head) this.head = Buffer.from(part); }
                        else if (!isTag(part, "OpusTags")) out.push(part);
                    }
                    part = null; skip = false;
                }
            }
            this.cont = part;
            pos += 27 + nseg + body;
        }
        this.buf = b.subarray(pos);
        return out;
    }
}
class OggOpusWriter {
    constructor(head, serial) {
        this.head = head; this.serial = (serial || 0x6e6f7276) >>> 0;
        this.pre = head.length >= 12 ? head.readUInt16LE(10) : 312;
        this.seq = 0; this.samples = 0;
    }
    _page(packets, flags, granule) {
        const segs = [];
        for (const p of packets) { let n = p.length; while (n >= 255) { segs.push(255); n -= 255; } segs.push(n); }
        const h = Buffer.alloc(27 + segs.length);
        h.write("OggS", 0, "latin1"); h[4] = 0; h[5] = flags;
        h.writeUInt32LE(granule % 4294967296, 6); h.writeUInt32LE(Math.floor(granule / 4294967296), 10);
        h.writeUInt32LE(this.serial, 14); h.writeUInt32LE(this.seq++, 18); h.writeUInt32LE(0, 22);
        h[26] = segs.length; segs.forEach((s, i) => { h[27 + i] = s; });
        const pg = Buffer.concat([h, ...packets]);
        pg.writeUInt32LE(oggCrc(pg), 22);
        return pg;
    }
    headers() {
        const v = Buffer.from("claude-site", "latin1");
        const tags = Buffer.alloc(8 + 4 + v.length + 4);
        tags.write("OpusTags", 0, "latin1"); tags.writeUInt32LE(v.length, 8); v.copy(tags, 12); tags.writeUInt32LE(0, 12 + v.length);
        return Buffer.concat([this._page([this.head], 2, 0), this._page([tags], 0, 0)]);
    }
    // يكتب الحزم صفحات (حوالي ثانية للصفحة)؛ eos = آخر صفحة بالملف
    audio(packets, eos) {
        const pages = [];
        let grp = [], segs = 0, dur = 0;
        const flush = last => {
            if (!grp.length) return;
            this.samples += dur;
            pages.push(this._page(grp, last && eos ? 4 : 0, this.pre + this.samples));
            grp = []; segs = 0; dur = 0;
        };
        for (let i = 0; i < packets.length; i++) {
            const p = packets[i], need = Math.floor(p.length / 255) + 1;
            if (grp.length >= 50 || segs + need > 250) flush(false);
            grp.push(p); segs += need; dur += opusSamples(p);
        }
        flush(true);
        return pages.length ? Buffer.concat(pages) : Buffer.alloc(0);
    }
}
// يعيد بناء ملف Ogg Opus كامل كستريم واحد نظيف. يرجّع null إذا ما قدر (نرجع للأصلي).
function remuxOgg(buf) {
    try {
        const rd = new OggOpusReader();
        const pk = rd.push(buf);
        if (!rd.head || !pk.length) return null;
        const w = new OggOpusWriter(rd.head);
        return Buffer.concat([w.headers(), w.audio(pk, true)]);
    } catch (e) { console.error("remuxOgg:", e.message); return null; }
}

const voiceCache = new Map();
async function voiceBuffer(sid, ended, uid, db) {
    const ck = sid + "|" + (uid || "");
    const c = voiceCache.get(ck);
    if (c && (ended ? (c.ended && Date.now() - c.t < 10 * 60 * 1000) : Date.now() - c.t < 2000)) return c.buf;
    const parts = await db.Chunk.find({ sid, uid: uid || null }).sort({ seq: 1 }).select("data").lean();
    let buf = Buffer.concat(parts.map(x => binOf(x.data)));
    const rm = buf.length ? remuxOgg(buf) : null;      // ستريم واحد نظيف بأوقات صحيحة → التقديم/التأخير يمشي صح
    if (rm && rm.length) buf = rm;
    if (buf.length) {
        voiceCache.set(ck, { buf, t: Date.now(), ended: !!ended });
        while (voiceCache.size > 6) voiceCache.delete(voiceCache.keys().next().value);
    }
    return buf;
}
app.get("/api/voice/:sid", auth, wrap(async (req, res) => {
    const sid = String(req.params.sid || "");
    if (!/^[\w-]{4,60}$/.test(sid)) return res.status(400).json({ error: "تسجيل غير صحيح" });
    const fs_ = await vFindSess(sid);
    const d = fs_ && fs_.d;
    if (!d) return res.status(404).json({ error: "التسجيل غير موجود (انحذف أو انتهت مدة حفظه)" });
    const live = !d.endedAt && d.lastAt && Date.now() - new Date(d.lastAt).getTime() < 120000;
    res.json({ session: {
        sid, chName: d.chName || "", startedAt: new Date(d.startedAt).getTime(),
        endedAt: d.endedAt ? new Date(d.endedAt).getTime() : null, lastAt: d.lastAt ? new Date(d.lastAt).getTime() : null,
        live: !!live, hasAudio: (d.chunks || 0) > 0, pkts: d.pkts || 0, decErr: d.decErr || null, dbg: d.dbg || "", dep: d.dep || "", tracks: d.tracks || {},
        stays: (d.stays || []).map(x => ({ uid: String(x.uid), name: x.name || x.tag || x.uid, avatar: x.avatar || null, start: Number(x.start), end: x.end ? Number(x.end) : null })),
        speech: (d.speech || []).filter(e => Array.isArray(e) && e.length >= 3),
        mutes: (d.mutes || []).filter(e => Array.isArray(e) && e.length >= 3),
    } });
}));
app.get("/api/voice/:sid/audio", auth, wrap(async (req, res) => {
    const sid = String(req.params.sid || "");
    if (!/^[\w-]{4,60}$/.test(sid)) return res.status(400).end();
    const fs_ = await vFindSess(sid, "endedAt");
    const d = fs_ && fs_.d;
    if (!d) return res.status(404).end();
    const uidq = String(req.query.u || "");
    if (uidq && !/^\d{5,25}$/.test(uidq)) return res.status(400).end();
    const buf = await voiceBuffer(sid, !!d.endedAt, uidq || null, fs_.db);
    if (!buf.length) return res.status(404).end();
    const total = buf.length;
    res.set({ "Content-Type": "audio/ogg", "Accept-Ranges": "bytes", "Cache-Control": d.endedAt ? "private, max-age=300" : "no-store" });
    const rg = /^bytes=(\d*)-(\d*)$/.exec(String(req.headers.range || ""));
    if (rg && (rg[1] !== "" || rg[2] !== "")) {
        const start = rg[1] === "" ? Math.max(0, total - parseInt(rg[2], 10)) : parseInt(rg[1], 10);
        const end = rg[1] === "" || rg[2] === "" ? total - 1 : Math.min(parseInt(rg[2], 10), total - 1);
        if (start > end || start >= total) return res.status(416).set("Content-Range", "bytes */" + total).end();
        return res.status(206).set({ "Content-Range": "bytes " + start + "-" + end + "/" + total, "Content-Length": String(end - start + 1) }).end(buf.subarray(start, end + 1));
    }
    res.set("Content-Length", String(total));
    res.end(buf);
}));

// ── API: اللوق ──
const escRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// ── بحث اللوق بالوقت والتاريخ (عربي / إنجليزي) ──
const TZ_OFF = "+03:00";   // توقيت الرياض
const FILL = "\u0001";
const normQ = s => String(s || "")
    .replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, " ")
    .replace(/[٠-٩]/g, d => String(d.charCodeAt(0) - 0x0660))
    .replace(/[۰-۹]/g, d => String(d.charCodeAt(0) - 0x06F0))
    .replace(/[أإآٱ]/g, "ا").replace(/ى/g, "ي").replace(/ة/g, "ه").replace(/،/g, " ")
    .toLowerCase();
const MONTHS_Q = {
    يناير: 1, فبراير: 2, مارس: 3, ابريل: 4, مايو: 5, يونيو: 6, يونيه: 6, يوليو: 7, يوليه: 7, اغسطس: 8, سبتمبر: 9, اكتوبر: 10, نوفمبر: 11, ديسمبر: 12,
    شباط: 2, اذار: 3, نيسان: 4, ايار: 5, حزيران: 6, تموز: 7, ايلول: 9,
    january: 1, february: 2, march: 3, april: 4, may: 5, june: 6, july: 7, august: 8, september: 9, october: 10, november: 11, december: 12,
    jan: 1, feb: 2, apr: 4, jun: 6, jul: 7, aug: 8, sept: 9, sep: 9, oct: 10, nov: 11, dec: 12,
};
const DOW_Q = {   // 1 = الأحد (نفس ترقيم MongoDB)
    احد: 1, اثنين: 2, اتنين: 2, ثلاثاء: 3, ثلاثا: 3, اربعاء: 4, اربعا: 4, خميس: 5, جمعه: 6, سبت: 7,
    sunday: 1, monday: 2, tuesday: 3, wednesday: 4, thursday: 5, friday: 6, saturday: 7,
};
const altOf = o => Object.keys(o).sort((a, b) => b.length - a.length).join("|");
const PER = "am|pm|ص|م|صباحا|صباح|مساء|ظهرا|ظهر|عصرا|عصر|ليلا|ليل|فجرا|فجر";
const PFX = "(?:(?:الساعه|ساعه|at)\\s*)?";
const NB = "(?<![\\p{L}\\d:.\\/-])", NA = "(?![\\d:.\\/-])";
const SEP = "\\s*[-\\/.]\\s*";
const RE_ISO = new RegExp(NB + "(\\d{4})" + SEP + "(\\d{1,2})" + SEP + "(\\d{1,2})" + NA, "gu");
const RE_DMY = new RegExp(NB + "(\\d{1,2})" + SEP + "(\\d{1,2})" + SEP + "(\\d{4})" + NA, "gu");
const RE_YM = new RegExp(NB + "(\\d{4})\\s*[-\\/]\\s*(\\d{1,2})" + NA, "gu");
const RE_DM = new RegExp(NB + "(\\d{1,2})\\s*[-\\/]\\s*(\\d{1,2})" + NA, "gu");
const RE_TCOL = new RegExp(PFX + NB + "(\\d{1,2}):(\\d{2})(?::\\d{2})?(?:\\s*(" + PER + ")[\\u064B-\\u065F]*(?![\\p{L}]))?", "gu");
const RE_THOUR = new RegExp(PFX + NB + "(\\d{1,2})\\s*(" + PER + ")[\\u064B-\\u065F]*(?![\\p{L}])", "gu");
const RE_THPFX = new RegExp("(?:الساعه|ساعه|at)\\s*(\\d{1,2})(?![\\d:.\\/-])", "gu");
const RE_MONTH = new RegExp("(?:(?<![\\d:.\\/-])(\\d{1,2})\\s*)?(?<![\\p{L}])(" + altOf(MONTHS_Q) + ")(?![\\p{L}])(?:\\s*(\\d{1,2})(?![\\d:.\\/-]))?(?:\\s*(20\\d{2})(?!\\d))?", "gu");
const RE_DOW = new RegExp("(?<![\\p{L}\\d])(?:ال)?(" + altOf(DOW_Q) + ")(?![\\p{L}])", "gu");
const RE_YEAR = new RegExp(NB + "(20\\d{2})" + NA, "gu");
const REL_Q = [
    [/(?<![\p{L}\d])(?:اول\s+امس|قبل\s+امس|day\s+before\s+yesterday)(?![\p{L}])/gu, -2],
    [/(?<![\p{L}\d])(?:امس|البارحه|yesterday)(?![\p{L}])/gu, -1],
    [/(?<![\p{L}\d])(?:اليوم|today)(?![\p{L}])/gu, 0],
];
const STOP_Q = /^(في|شهر|يوم|بتاريخ|تاريخ|وقت|الوقت|ساعه|الساعه|ميلادي|عام|سنه|at|on|in|of|the|date|time|day|month|year)$/;
const perOf = p => (p[0] === "a" || p[0] === "ص" || p.startsWith("فجر")) ? "am" : (p[0] === "p" || p[0] === "م" || p[0] === "ع") ? "pm" : p[0] === "ظ" ? "noon" : "night";
function hoursFor(h, per) {
    if (h > 23) return null;
    if (per === "am") return [h === 12 ? 0 : h];
    if (per === "pm") return [h < 12 ? h + 12 : h];
    if (per === "noon") return [h >= 1 && h <= 5 ? h + 12 : h];
    if (per === "night") return [h === 12 ? 0 : (h >= 6 && h < 12 ? h + 12 : h)];
    if (h === 0 || h > 12) return [h];
    return [h, (h + 12) % 24];
}
// يحلّل نص البحث: يطلّع شروط الوقت/التاريخ، والباقي يبقى بحث بالاسم
function parseWhen(q) {
    const raw = String(q || "").trim();
    const none = { conds: [], rest: raw };
    if (!raw || /^\d{12,}$/.test(raw)) return none;
    const s = normQ(raw);
    if (s.length !== raw.length) return none;
    const G = {}; let any = false, w = s;
    const eat = (re, fn) => { w = w.replace(re, (m, ...g) => { if (!fn(g)) return m; any = true; return FILL.repeat(m.length); }); };
    const okD = v => v >= 1 && v <= 31, okM = v => v >= 1 && v <= 12, okY = v => v >= 2020 && v <= new Date().getFullYear() + 1;
    eat(RE_ISO, g => { const y = +g[0], m = +g[1], d = +g[2]; if (!okY(y) || !okM(m) || !okD(d)) return false; G.y = y; G.m = m; G.day = d; return true; });
    eat(RE_DMY, g => { const d = +g[0], m = +g[1], y = +g[2]; if (!okY(y) || !okM(m) || !okD(d)) return false; G.y = y; G.m = m; G.day = d; return true; });
    eat(RE_YM, g => { const y = +g[0], m = +g[1]; if (!okY(y) || !okM(m)) return false; G.y = y; G.m = m; return true; });
    eat(RE_DM, g => { let d = +g[0], m = +g[1]; if (m > 12 && d <= 12) [d, m] = [m, d]; if (!okM(m) || !okD(d)) return false; G.m = m; G.day = d; return true; });
    const setTime = (h, min, per) => { const hs = hoursFor(h, per ? perOf(per) : null); if (!hs || (min != null && min > 59)) return false; G.hours = hs; if (min != null) G.min = min; return true; };
    eat(RE_TCOL, g => setTime(+g[0], +g[1], g[2]));
    eat(RE_THOUR, g => setTime(+g[0], null, g[1]));
    eat(RE_THPFX, g => setTime(+g[0], null, null));
    for (const [re, back] of REL_Q) eat(re, () => {
        const k = dayKeyOf(Date.now() + back * DAY); G.y = +k.slice(0, 4); G.m = +k.slice(5, 7); G.day = +k.slice(8, 10); return true;
    });
    eat(RE_MONTH, g => {
        const m = MONTHS_Q[g[1].replace(/\s+/g, " ")]; const d = g[0] || g[2];
        if (!m || (d && !okD(+d))) return false;
        G.m = m; if (d) G.day = +d; if (g[3]) G.y = +g[3]; return true;
    });
    eat(RE_DOW, g => { G.dow = DOW_Q[g[0]]; return !!G.dow; });
    eat(RE_YEAR, g => { if (!okY(+g[0])) return false; G.y = +g[0]; return true; });
    if (!any) return none;
    let rest = "";
    for (let i = 0; i < raw.length; i++) rest += w[i] === FILL ? " " : raw[i];
    rest = rest.split(/\s+/).filter(t => t && !STOP_Q.test(normQ(t)) && !/^[\s،,.:;\-\/\\|]+$/.test(t)).join(" ");
    const part = op => ({ [op]: { date: "$createdAt", timezone: TZ_OFF } });
    const conds = [];
    if (G.y != null) conds.push({ $eq: [part("$year"), G.y] });
    if (G.m != null) conds.push({ $eq: [part("$month"), G.m] });
    if (G.day != null) conds.push({ $eq: [part("$dayOfMonth"), G.day] });
    if (G.dow != null) conds.push({ $eq: [part("$dayOfWeek"), G.dow] });
    if (G.hours) conds.push({ $in: [part("$hour"), G.hours] });
    if (G.min != null) conds.push({ $eq: [part("$minute"), G.min] });
    return { conds, rest };
}

// كاش لقائمة أعضاء السيرفر (من البوت) — لعرض اسم الشخص بالسيرفر ويوزره في تفاصيل العملية
let memCache = { t: 0, map: null }, memInflight = null;
async function getMemberMap() {
    if (memCache.map && Date.now() - memCache.t < 120000) return memCache.map;
    if (!memInflight) memInflight = (async () => {
        try {
            const r = await callBot("perm_members", {}, 60000);
            const map = new Map(); (r.members || []).forEach(m => map.set(String(m.id), m));
            memCache = { t: Date.now(), map };
            return map;
        } catch (e) { if (memCache.map) return memCache.map; throw e; }
        finally { memInflight = null; }
    })();
    return memInflight;
}
app.get("/api/events", auth, wrap(async (req, res) => {
    const { q, cat, unres, before, cu, from, to } = req.query;
    const f = {};
    if (cu === "1") f["data.catchup"] = true;
    if (cat === "sus") f.kind = "suspicious";
    else if (cat === "newacc") f.rule = "new_account";
    else if (cat === "probot") f["data.probot"] = true;
    else if (cat) f.cat = cat;
    if (unres === "1") { f.kind = "suspicious"; f.resolved = false; }
    // فلتر الوقت (من/إلى) — مباشرة على createdAt من قاعدة البيانات، القيم بالـ ms
    const ca = {}, fromN = Number(from), toN = Number(to);
    if (from && isFinite(fromN)) ca.$gte = new Date(fromN);
    let lt = (to && isFinite(toN)) ? toN : null;
    if (before) lt = lt == null ? Number(before) : Math.min(lt, Number(before));
    if (lt != null) ca.$lt = new Date(lt);
    if (Object.keys(ca).length) f.createdAt = ca;
    if (q && String(q).trim()) {
        const t = String(q).trim(), w = parseWhen(t);
        if (w.conds.length) f.$expr = { $and: w.conds };          // بحث بالوقت / التاريخ
        const nm = w.conds.length ? w.rest : t;                    // الباقي بحث بالاسم / الآيدي
        if (nm) { const re = new RegExp(escRe(nm), "i"); f.$or = [{ actorId: nm }, { targetId: nm }, { actorTag: re }, { targetTag: re }]; }
    }
    const list = await Event.find(f).sort({ createdAt: -1 }).limit(50).select("-data.messages").lean();
    const evIds = list.map(e => e._id);
    const inqIds = list.map(e => e.data && e.data.inqId).filter(x => x && mongoose.isValidObjectId(x));
    const inqs = evIds.length ? await Inquiry.find({ $or: [{ eventId: { $in: evIds } }, { _id: { $in: inqIds } }] }).select("eventId dmTag status reason").lean() : [];
    const byEv = {}, byId = {};
    inqs.forEach(i => { if (i.eventId) byEv[String(i.eventId)] = i; byId[String(i._id)] = i; });
    res.json({ events: list.map(e => {
        const i = (e.data && e.data.inqId && byId[String(e.data.inqId)]) || byEv[String(e._id)];
        return { ...e, hasMsgs: !!(e.data && (e.data.act === "bulk_delete" || e.data.act === "mass_msg_delete")), inq: i ? { id: String(i._id), status: i.status, dmTag: i.dmTag } : null };
    }) });
}));
// ── تفاصيل عملية وحدة (للفورم اللي يطلع لما تضغط على العملية) ──
app.get("/api/events/:id/info", auth, wrap(async (req, res) => {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: "عملية غير صحيحة" });
    const e = await Event.findById(req.params.id).select("-data.messages").lean();
    if (!e) return res.status(404).json({ error: "العملية غير موجودة" });
    const d = e.data || {};
    res.json({ event: {
        _id: String(e._id), title: e.title, details: e.details, cat: e.cat, rule: e.rule, kind: e.kind, severity: e.severity, count: e.count || 1,
        resolved: !!e.resolved, resolvedBy: e.resolvedBy || null, resolvedAt: e.resolvedAt || null, createdAt: e.createdAt,
        actorId: e.actorId || null, actorTag: e.actorTag || null, targetId: e.targetId || null, targetTag: e.targetTag || null,
        channel: d.channel || null, probot: !!d.probot, catchup: !!d.catchup,
        images: (Array.isArray(d.images) ? d.images : []).filter(i => i && i.id).map(i => ({ id: String(i.id) })),
        hasMsgs: d.act === "bulk_delete" || d.act === "mass_msg_delete",
        recRoom: !!d.recRoom, recSid: d.recRoom && d.sid ? String(d.sid) : null,
        prof: d.profanity ? { at: Number(d.at) || new Date(e.createdAt).getTime(), word: String(d.word || "").slice(0, 60) } : null,
        remedyLabel: e.remedy && e.remedy.label ? String(e.remedy.label) : null,
    } });
}));
// اسم الشخص بالسيرفر + يوزره (من قائمة أعضاء البوت)
app.get("/api/people/lookup", auth, wrap(async (req, res) => {
    const ids = [...new Set(String(req.query.ids || "").split(",").map(x => x.trim()).filter(x => /^\d{5,25}$/.test(x)))].slice(0, 6);
    if (!ids.length) return res.json({ ok: true, people: {} });
    const map = await getMemberMap().catch(() => null);
    if (!map) return res.json({ ok: false, people: {} });
    const people = {};
    ids.forEach(id => { const m = map.get(id); if (m) people[id] = { server: m.server || null, global: m.global || null, username: m.username || null, avatar: m.avatar || null, bot: !!m.bot }; });
    res.json({ ok: true, people });
}));
app.get("/api/events/:id/messages", auth, wrap(async (req, res) => {
    const e = await Event.findById(req.params.id).lean();
    res.json({ messages: (e && e.data && e.data.messages) || [], channel: e?.data?.channel, probot: !!e?.data?.probot, title: e?.title });
}));

async function panelLog(req, title, details, extra = {}) {
    await LOGCAT({ cat: "panel", title, details, actorId: req.session.user.id, actorTag: req.session.user.tag, data: { act: "panel_action" }, ...extra });
}

// ── قائمة السب (للقائد والنائب فقط) ──
app.get("/api/prof/words", auth, full, wrap(async (req, res) => {
    const list = await ProfWord.find({}).sort({ count: -1, addedAt: -1 }).lean();
    const st = await StatMeta.findById("profStt").lean().catch(() => null);
    res.json({
        words: list.map(w => ({ id: String(w._id), word: w.word, enabled: w.enabled !== false, count: w.count || 0, addedAt: w.addedAt, addedByTag: w.addedByTag || "—", lastAt: w.lastAt || null, lastByTag: w.lastByTag || null, countSince: w.countSince || w.addedAt })),
        total: list.reduce((a, w) => a + (w.count || 0), 0), stt: st ? st.value : "unknown",
    });
}));
app.post("/api/prof/words", auth, full, wrap(async (req, res) => {
    const raw = String(req.body.words != null ? req.body.words : (req.body.word || ""));
    const parts = [...new Set(raw.split(/[,،;؛\n\r]+/).map(x => x.trim()).filter(Boolean))].slice(0, 50);
    if (!parts.length) return res.status(400).json({ error: "اكتب كلمة وحدة على الأقل" });
    const me = req.session.user, added = [], skipped = [];
    for (const w of parts) {
        const norm = profNorm(w);
        if (norm.length < 2 || norm.length > 40) { skipped.push(w); continue; }
        if (await ProfWord.findOne({ norm }).lean()) { skipped.push(w); continue; }
        await ProfWord.create({ word: w.slice(0, 40), norm, addedById: me.id, addedByTag: me.tag, addedByAvatar: me.avatar || null });
        added.push(w);
    }
    if (!added.length) return res.status(400).json({ error: "الكلمة موجودة من قبل أو غير صالحة (حرفين على الأقل)" });
    await panelLog(req, "إضافة كلمات لقائمة السب", "الكلمات: " + added.join("، "));
    res.json({ ok: true, added: added.length, skipped });
}));
const profWordById = async (req, res) => {
    if (!mongoose.isValidObjectId(req.params.id)) { res.status(400).json({ error: "كلمة غير صحيحة" }); return null; }
    const w = await ProfWord.findById(req.params.id);
    if (!w) { res.status(404).json({ error: "الكلمة غير موجودة" }); return null; }
    return w;
};
app.delete("/api/prof/words/:id", auth, full, wrap(async (req, res) => {
    const w = await profWordById(req, res); if (!w) return;
    await ProfWord.deleteOne({ _id: w._id });
    await panelLog(req, "حذف كلمة من قائمة السب", "الكلمة: " + w.word + " (انقالت " + (w.count || 0) + " مرة)");
    res.json({ ok: true });
}));
app.post("/api/prof/words/:id/toggle", auth, full, wrap(async (req, res) => {
    const w = await profWordById(req, res); if (!w) return;
    w.enabled = w.enabled === false; await w.save();
    await panelLog(req, w.enabled ? "تشغيل كلمة بقائمة السب" : "إيقاف كلمة بقائمة السب", "الكلمة: " + w.word);
    res.json({ ok: true, enabled: w.enabled });
}));
app.post("/api/prof/words/:id/reset", auth, full, wrap(async (req, res) => {
    const w = await profWordById(req, res); if (!w) return;
    const old = w.count || 0;
    w.count = 0; w.lastAt = null; w.lastById = null; w.lastByTag = null; w.countSince = new Date(); await w.save();
    await panelLog(req, "تصفير عدّاد كلمة", "الكلمة: " + w.word + " (كان " + old + ")");
    res.json({ ok: true });
}));

// ── تنفيذ العلاج (الأزرار) — البوت هو اللي ينفّذ ──
app.post("/api/events/:id/remedy", auth, full, wrap(async (req, res) => {
    const e = await Event.findById(req.params.id);
    if (!e || !e.remedy) return res.status(404).json({ error: "ما فيه إجراء لهذي العملية" });
    const out = await callBot("remedy", { remedy: JSON.parse(JSON.stringify(e.remedy)), who: req.session.user.tag }, 90000);
    const msg = out.msg;
    if (!e.resolved) { e.resolved = true; e.resolvedBy = req.session.user.tag; e.resolvedAt = new Date(); e.updatedAt = new Date(); await e.save(); }   // لو كانت محلولة قبل نخلّي اللي حلّها كما هو
    await panelLog(req, "تنفيذ إجراء: " + e.remedy.label.replace(/^\S+\s/, ""), "العملية: " + e.title + " — " + msg);
    res.json({ ok: true, msg });
}));
app.post("/api/events/:id/resolve", auth, full, wrap(async (req, res) => {
    const e = await Event.findById(req.params.id);
    if (!e) return res.status(404).json({ error: "غير موجودة" });
    e.resolved = true; e.resolvedBy = req.session.user.tag; e.resolvedAt = new Date(); e.updatedAt = new Date(); await e.save();
    await panelLog(req, "حل عملية مشبوهة", "العملية: " + e.title);
    res.json({ ok: true });
}));

// ── استفسار الرتب: زر في اللوق يرسل للعضو بالخاص يسأله ليش عطى الرتبة ──
app.post("/api/events/:id/inquire", auth, full, wrap(async (req, res) => {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: "عملية غير صحيحة" });
    const e = await Event.findById(req.params.id).lean();
    if (!e) return res.status(404).json({ error: "العملية غير موجودة" });
    if (e.cat !== "role" || !e.actorId || !e.data || e.data.act !== "member_roles" || !String(e.details || "").includes("أُعطي")) return res.status(400).json({ error: "الزر فقط لعمليات إعطاء رتبة لعضو" });
    if (await Inquiry.findOne({ eventId: e._id })) return res.status(409).json({ error: "انرسل استفسار على هذي العملية من قبل" });
    if (await Inquiry.findOne({ dmId: e.actorId, status: "sent" })) return res.status(409).json({ error: "فيه استفسار مفتوح لهذا الشخص وينتظر رده" });
    const u = req.session.user;
    const inq = await Inquiry.create({
        eventId: e._id, dmId: e.actorId, dmTag: e.actorTag, subjectTag: e.targetTag || null,
        about: [e.title, e.details].filter(Boolean).join(" — ").slice(0, 500),
        senderId: u.id, senderTag: u.tag, senderAvatar: u.avatar,
    });
    try { await callBot("inq_send", { id: String(inq._id) }, 30000); }
    catch (err) { await Inquiry.deleteOne({ _id: inq._id }).catch(() => {}); throw err; }
    await panelLog(req, "إرسال استفسار عن رتبة", "المرسل له: " + (e.actorTag || e.actorId) + (e.targetTag ? "\nعن إعطاء: " + e.targetTag : ""), { targetId: e.actorId, targetTag: e.actorTag });
    res.json({ ok: true });
}));
app.post("/api/inquiries/:id/decide", auth, full, wrap(async (req, res) => {
    const d = req.body && req.body.decision;
    if (!["covenant", "investigation"].includes(d)) return res.status(400).json({ error: "قرار غير صحيح" });
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: "استفسار غير صحيح" });
    const u = req.session.user;
    // قفل ذري: ما ينفّذ القرار إلا مرة وحدة
    const inq = await Inquiry.findOneAndUpdate({ _id: req.params.id, status: "replied" },
        { $set: { status: d, decidedBy: u.tag, decidedById: u.id, decidedAvatar: u.avatar, decidedAt: new Date() } }, { new: true }).lean();
    if (!inq) return res.status(409).json({ error: "تم اتخاذ قرار على هذا الاستفسار من قبل (أو العضو ما رد بعد)" });
    try { await callBot("inq_notify", { id: String(inq._id) }, 30000); }
    catch (err) {
        await Inquiry.updateOne({ _id: inq._id }, { $set: { status: "replied" }, $unset: { decidedBy: 1, decidedById: 1, decidedAvatar: 1, decidedAt: 1 } }).catch(() => {});
        throw err;
    }
    await panelLog(req, d === "covenant" ? "تم التعاهد (استفسار رتبة)" : "تحويل للتحقيق (استفسار رتبة)", "العضو: " + (inq.dmTag || inq.dmId) + "\nالسبب اللي كتبه: " + String(inq.reason || "").slice(0, 300), { targetId: inq.dmId, targetTag: inq.dmTag });
    res.json({ ok: true });
}));

// ── API: البوتات ──
app.get("/api/bots", auth, wrap(async (req, res) => {
    const r = await callBot("bots");
    res.json({ bots: r.bots, presence: r.presence });
}));
app.post("/api/bots/:id/kick", auth, full, wrap(async (req, res) => {
    const r = await callBot("bot_kick", { id: req.params.id, who: req.session.user.tag });
    await panelLog(req, "طرد بوت", "البوت: " + r.name, { targetId: r.id, targetTag: r.name });
    res.json({ ok: true });
}));

// ── نشاط بوت معيّن آخر 7 أيام (من اللوق: أي عملية سواها البوت) ──
app.get("/api/bots/:id/activity", auth, wrap(async (req, res) => {
    const id = String(req.params.id || "");
    if (!/^\d{5,25}$/.test(id)) return res.status(400).json({ error: "آيدي البوت غير صحيح" });
    const today = dayKeyOf(Date.now()), from = addDays(today, -6);
    const evs = await Event.find({ actorId: id, createdAt: { $gte: dayStart(from) } }).sort({ createdAt: -1 }).limit(1000)
        .select("title details cat rule kind severity targetTag resolved resolvedBy createdAt actorTag").lean();
    const days = [];
    for (let k = from; k <= today; k = addDays(k, 1)) {
        const l = evs.filter(e => dayKeyOf(e.createdAt) === k);
        days.push({ d: k, total: l.length, sus: l.filter(e => e.kind === "suspicious").length });
    }
    const byCat = {}; evs.forEach(e => { const c = e.cat || "other"; byCat[c] = (byCat[c] || 0) + 1; });
    res.json({
        id, from, to: today, name: evs.length ? evs[0].actorTag : null,
        total: evs.length, sus: evs.filter(e => e.kind === "suspicious").length, unresolved: evs.filter(e => e.kind === "suspicious" && !e.resolved).length,
        days, byCat, truncated: evs.length >= 1000,
        ops: evs.slice(0, 500).map(e => ({ id: String(e._id), title: e.title, details: String(e.details || "").slice(0, 400), cat: e.cat, rule: e.rule, sus: e.kind === "suspicious",
            severity: e.severity, target: e.targetTag, resolved: !!e.resolved, resolvedBy: e.resolvedBy || null, createdAt: e.createdAt })),
    });
}));

// ── إحصائيات: أيام / أسابيع / عدد الأعضاء ──
const DAY = 864e5;
const dayKeyOf = t => new Date(new Date(t).getTime() + 3 * 3600e3).toISOString().slice(0, 10);   // تاريخ اليوم بتوقيت الرياض
const keyToMs = k => Date.parse(k + "T00:00:00Z");
const addDays = (k, n) => new Date(keyToMs(k) + n * DAY).toISOString().slice(0, 10);
const dayStart = k => new Date(keyToMs(k) - 3 * 3600e3);                                          // بداية اليوم بتوقيت الرياض
const isKey = k => /^\d{4}-\d{2}-\d{2}$/.test(k || "") && !isNaN(keyToMs(k));

async function getEpoch() {
    let m = await StatMeta.findById("epoch").lean();
    if (m) return m.value;
    const first = await Event.findOne().sort({ createdAt: 1 }).select("createdAt").lean();
    const v = dayKeyOf(first ? first.createdAt : Date.now());
    try { await StatMeta.create({ _id: "epoch", value: v }); } catch { m = await StatMeta.findById("epoch").lean(); return m ? m.value : v; }
    return v;
}
const loadStats = () => DailyStat.find().sort({ _id: 1 }).lean();
const membersOn = (docs, key) => { let r = null; for (const d of docs) { if (d._id <= key) r = d; else break; } return r ? { key: r._id, value: r.members } : null; };
function memberChange(docs, from, to, live) {
    const end = (live != null && to === dayKeyOf(Date.now())) ? { key: to, value: live } : membersOn(docs, to);
    const base = membersOn(docs, addDays(from, -1));
    return { end: end ? end.value : null, base: base ? base.value : null, baseKey: base ? base.key : null, delta: end && base ? end.value - base.value : null };
}
function dayRows(evs, docs, from, to) {
    const rows = [];
    for (let k = from; k <= to; k = addDays(k, 1)) {
        const list = evs.filter(e => dayKeyOf(e.createdAt) === k);
        const end = membersOn(docs, k), base = membersOn(docs, addDays(k, -1));
        rows.push({ d: k, total: list.length, resolved: list.filter(e => e.resolved).length, unresolved: list.filter(e => !e.resolved).length,
            members: end ? end.value : null, delta: end && base ? end.value - base.value : null });
    }
    return rows;
}
const countBy = evs => { const o = {}; evs.forEach(e => { const k = e.rule || "other"; o[k] = (o[k] || 0) + 1; }); return o; };

// يبني قائمة الأسابيع (كل أسبوع 7 أيام من أول يوم تسجيل) ويحفظ الأسابيع المكتملة بالأرشيف
async function buildWeeks() {
    const epoch = await getEpoch(), today = dayKeyOf(Date.now());
    const cur = Math.floor((keyToMs(today) - keyToMs(epoch)) / DAY / 7) + 1;
    const docs = await loadStats();
    const retentionStart = dayKeyOf(Date.now() - 59 * DAY);   // الأحداث تنحذف بعد 60 يوم
    const evs = await Event.find({ kind: "suspicious", createdAt: { $gte: dayStart(epoch) } }).select("rule resolved createdAt").lean();
    const arch = {}; (await WeekArchive.find().lean()).forEach(a => arch[a._id] = a);
    const weeks = [];
    for (let n = 1; n <= cur; n++) {
        const start = addDays(epoch, (n - 1) * 7), end = addDays(epoch, n * 7 - 1);
        const upto = end < today ? end : today, complete = end < today;
        const inWeek = evs.filter(e => { const k = dayKeyOf(e.createdAt); return k >= start && k <= end; });
        const mc = memberChange(docs, start, upto, null);
        let w = { no: n, start, end, complete, total: inWeek.length, resolved: inWeek.filter(e => e.resolved).length, unresolved: inWeek.filter(e => !e.resolved).length,
            byRule: countBy(inWeek), days: dayRows(inWeek, docs, start, upto), membersEnd: mc.end, membersBase: mc.base, delta: mc.delta };
        const a = arch[n];
        if (!inWeek.length && a && a.total) w = { ...w, total: a.total, resolved: a.resolved, unresolved: a.unresolved, byRule: a.byRule || {}, days: a.days || w.days, fromArchive: true };
        else if (complete && start >= retentionStart) {
            await WeekArchive.updateOne({ _id: n }, { $set: { start, end, total: w.total, resolved: w.resolved, unresolved: w.unresolved, byRule: w.byRule, days: w.days, savedAt: new Date() } }, { upsert: true }).catch(() => {});
        }
        weeks.push(w);
    }
    return { epoch, today, current: cur, weeks };
}
async function archiveWeeks() { try { await buildWeeks(); } catch (e) { console.error("archiveWeeks:", e.message); } }

app.get("/api/stats/weeks", auth, wrap(async (req, res) => {
    const w = await buildWeeks();
    res.json({ today: w.today, current: w.current, weeks: w.weeks.map(x => ({ no: x.no, start: x.start, end: x.end, complete: x.complete, total: x.total, resolved: x.resolved, unresolved: x.unresolved, membersEnd: x.membersEnd, delta: x.delta })) });
}));
app.get("/api/stats/range", auth, wrap(async (req, res) => {
    const from = String(req.query.from || ""), to = String(req.query.to || req.query.from || "");
    if (!isKey(from) || !isKey(to) || from > to || keyToMs(to) - keyToMs(from) > 62 * DAY) return res.status(400).json({ error: "تاريخ غير صحيح" });
    const docs = await loadStats(), liveM = await liveMembers();
    const rangeQ = { $gte: dayStart(from), $lt: dayStart(addDays(to, 1)) };
    const evs = await Event.find({ kind: "suspicious", createdAt: rangeQ }).sort({ createdAt: -1 }).limit(2000)
        .select("title details rule severity actorTag targetTag resolved resolvedBy createdAt").lean();
    const joins = await Event.countDocuments({ kind: "normal", cat: "join", createdAt: rangeQ });
    const leaves = await Event.countDocuments({ kind: "normal", cat: { $in: ["leave", "kick", "ban"] }, createdAt: rangeQ });
    let out = {
        from, to, total: evs.length, resolved: evs.filter(e => e.resolved).length, unresolved: evs.filter(e => !e.resolved).length, byRule: countBy(evs),
        days: dayRows(evs, docs, from, to), members: memberChange(docs, from, to, liveM), joins, leaves, archived: false, truncated: evs.length > 500,
        ops: evs.slice(0, 500).map(e => ({ id: String(e._id), title: e.title, details: String(e.details || "").slice(0, 500), rule: e.rule, severity: e.severity,
            actor: e.actorTag, target: e.targetTag, resolved: !!e.resolved, resolvedBy: e.resolvedBy || null, createdAt: e.createdAt })),
    };
    const wk = parseInt(req.query.week, 10);
    if (!evs.length && wk > 0) {
        const a = await WeekArchive.findById(wk).lean();
        if (a && a.total) out = { ...out, total: a.total, resolved: a.resolved, unresolved: a.unresolved, byRule: a.byRule || {}, days: a.days || out.days, archived: true };
    }
    res.json(out);
}));


// ── استرجاع الفائت من سجل ديسكورد (البوت هو اللي يقرأ السجل) ──
let catchRunning = false;
app.post("/api/catchup", auth, full, wrap(async (req, res) => {
    let hours = parseInt(req.body.hours, 10) || 0;
    if (!hours) {
        hours = 24;
        const gm = await StatMeta.findById("lastGap").lean(), gs = gm ? Number(gm.value) : 0;
        if (gs && Date.now() - gs <= 7 * 864e5) hours = Math.max(hours, Math.ceil((Date.now() - gs) / 3600e3) + 1);
    }
    hours = Math.min(Math.max(hours, 1), 24 * 44);
    if (catchRunning) return res.status(409).json({ error: "فيه استرجاع شغّال الحين، انتظر يخلص" });
    catchRunning = true;
    try {
        const out = await callBot("catchup", { hours }, 600000);
        await panelLog(req, "استرجاع الفائت من سجل ديسكورد", "المدة: آخر " + hours + " ساعة\nالمسترجع: " + out.n + " عملية");
        res.json({ ok: true, n: out.n, hours, probot: out.probot, events: out.events });
    } finally { catchRunning = false; }
}));

// ── API: الإحصائيات ──
app.get("/api/stats", auth, wrap(async (req, res) => {
    const since = new Date(Date.now() - 7 * 864e5);
    const sus = await Event.find({ kind: "suspicious", createdAt: { $gte: since } }).select("rule createdAt resolved").lean();
    const dayKey = t => new Date(new Date(t).getTime() + 3 * 3600e3).toISOString().slice(0, 10);
    const days = [];
    for (let i = 6; i >= 0; i--) days.push({ d: dayKey(Date.now() - i * 864e5), n: 0 });
    const byRule = {};
    sus.forEach(e => {
        const d = days.find(x => x.d === dayKey(e.createdAt)); if (d) d.n++;
        byRule[e.rule || "other"] = (byRule[e.rule || "other"] || 0) + 1;
    });
    let bl;
    try { bl = await callBot("bots"); }
    catch (e) { bl = { bots: [], presence: await getPresence(), members: await liveMembers() }; }   // البوت طافي — نكمل بالباقي من القاعدة
    const bots = bl.bots;
    const online = bots.filter(b => b.status !== "offline" && b.status !== "unknown");
    const offline = bots.filter(b => b.status === "offline");
    res.json({
        week: sus.length, unresolved: sus.filter(e => !e.resolved).length, resolved: sus.filter(e => e.resolved).length,
        today: (() => { const t = sus.filter(e => dayKey(e.createdAt) === dayKey(Date.now())); return { total: t.length, resolved: t.filter(e => e.resolved).length, unresolved: t.filter(e => !e.resolved).length }; })(),
        days, byRule, members: bl.members, presence: bl.presence,
        bots: { total: bots.length, online: online.map(b => ({ id: b.id, name: b.name, status: b.status })), offline: offline.map(b => ({ id: b.id, name: b.name })) },
    });
}));


// ── API: صلاحيات السيرفر (القراءة والتعديل عن طريق البوت) ──
app.get("/api/perms/meta", auth, (req, res) => res.json({ role: permMeta(ROLE_PERMS), channel: permMeta(CHANNEL_PERMS) }));
app.get("/api/perms/roles", auth, wrap(async (req, res) => res.json(await callBot("roles"))));
app.get("/api/perms/roles/:id/members", auth, wrap(async (req, res) => res.json(await callBot("role_members", { id: req.params.id }, 60000))));
app.put("/api/perms/roles/:id", auth, full, wrap(async (req, res) => {
    const r = await callBot("role_update", { id: req.params.id, perms: req.body.perms || [], who: req.session.user.tag });
    await panelLog(req, "تعديل صلاحيات رتبة", "الرتبة: " + r.name + (r.add.length ? "\n➕ " + r.add.map(n => PERM_AR[n] || n).join("، ") : "") + (r.rem.length ? "\n➖ " + r.rem.map(n => PERM_AR[n] || n).join("، ") : ""), { targetId: r.id, targetTag: r.name });
    res.json({ ok: true });
}));
app.get("/api/perms/members", auth, wrap(async (req, res) => res.json(await callBot("perm_members", {}, 60000))));
app.put("/api/perms/members/:id/roles", auth, full, wrap(async (req, res) => {
    const r = await callBot("member_roles", { id: req.params.id, add: req.body.add, remove: req.body.remove, who: req.session.user.tag });
    roleCheck.delete(r.id);
    await panelLog(req, "تعديل رتب عضو", "العضو: " + r.tag + (r.add.length ? "\n➕ " + r.add.join("، ") : "") + (r.rem.length ? "\n➖ " + r.rem.join("، ") : ""), { targetId: r.id, targetTag: r.tag });
    res.json({ ok: true });
}));
app.get("/api/perms/channels", auth, wrap(async (req, res) => res.json(await callBot("channels", {}, 60000))));
app.put("/api/perms/channels/:id/:tid", auth, full, wrap(async (req, res) => {
    const r = await callBot("channel_edit", { id: req.params.id, tid: req.params.tid, allow: req.body.allow || [], deny: req.body.deny || [], who: req.session.user.tag });
    await panelLog(req, "تعديل صلاحيات قناة", "القناة: #" + r.name + "\nالهدف: " + (req.body.name || req.params.tid), { targetId: r.id, targetTag: r.name });
    res.json({ ok: true });
}));
app.delete("/api/perms/channels/:id/:tid", auth, full, wrap(async (req, res) => {
    const r = await callBot("channel_ow_delete", { id: req.params.id, tid: req.params.tid, who: req.session.user.tag });
    await panelLog(req, "حذف صلاحيات من قناة", "القناة: #" + r.name + "\nالمحذوف: " + r.target + (r.isRole ? " (رتبة)" : " (عضو)"), { targetId: r.id, targetTag: r.name });
    res.json({ ok: true });
}));

app.get("/api/perms/categories", auth, full, wrap(async (req, res) => res.json(await callBot("categories", {}, 60000))));
app.post("/api/perms/categories/apply", auth, full, wrap(async (req, res) => {
    const b = req.body || {};
    const r = await callBot("category_apply", { id: String(b.id || ""), roles: b.roles || [], allow: b.allow || [], deny: b.deny || [], children: !!b.children, who: req.session.user.tag }, 90000);
    const ar = l => (l || []).map(n => PERM_AR[n] || n).join("، ");
    await panelLog(req, "تعديل صلاحيات كاتجوري", "الكاتجوري: " + r.name + "\nالرتب: " + r.roles.join("، ") + "\n✓ " + (ar(b.allow) || "—") + "\n✗ " + (ar(b.deny) || "—") + "\nانطبقت على: " + r.done + (r.failed.length ? "\nفشل: " + r.failed.length : ""));
    res.json(r);
}));
app.post("/api/events/:id/sus-report", auth, wrap(async (req, res) => {
    await callBot("sus_report", { eventId: req.params.id, byId: req.session.user.id, byTag: req.session.user.tag });
    res.json({ ok: true });
}));
const extCall = (type, args) => wrap(async (req, res) => res.json(await callBot(type, { ...args(req), byId: req.session.user.id }, 30000)));
app.get("/api/ext", auth, extCall("ext_list", () => ({})));
app.post("/api/ext/check", auth, recAdmin, extCall("ext_check", r => ({ id: String(r.body.id || "") })));
app.post("/api/ext/add", auth, recAdmin, extCall("ext_add", r => ({ id: String(r.body.id || ""), mode: String(r.body.mode || "") })));
app.post("/api/ext/:id/rec", auth, recAdmin, extCall("ext_rec", r => ({ id: r.params.id, channelId: String(r.body.channelId || "") })));
app.get("/api/ext/:id/recinfo", auth, extCall("ext_recinfo", r => ({ id: r.params.id })));
app.get("/api/ext/:id/clips/:clip", auth, extCall("ext_clip", r => ({ id: r.params.id, clip: r.params.clip })));
app.delete("/api/ext/:id", auth, recAdmin, extCall("ext_remove", r => ({ id: r.params.id })));
app.get("/api/ext/:id/data/:what", auth, extCall("ext_data", r => ({ id: r.params.id, what: r.params.what })));
app.get("/api/ext/:id/events", auth, extCall("ext_events", r => ({ id: r.params.id, before: String(r.query.before || "") })));
app.post("/api/events/:id/warn", auth, full, wrap(async (req, res) => {
    await callBot("event_warn", { eventId: req.params.id, reason: String(req.body.reason || ""), byId: req.session.user.id, byTag: req.session.user.tag });
    res.json({ ok: true });
}));

// ── API: بوت تسجيل الرومات (صفحة لصاحبها فقط) — كل شي ينفّذه البوت على استضافته، الموقع بس يرسل الطلب ──
const recWho = req => ({ who: req.session.user.tag, whoId: req.session.user.id });
app.get("/api/rec/bots", auth, recAdmin, wrap(async (req, res) => res.json(await callRecBot("rec_list", recWho(req), 30000))));
app.get("/api/rec/rooms", auth, recAdmin, wrap(async (req, res) => res.json(await callRecBot("rec_rooms", recWho(req), 30000))));
app.post("/api/rec/create", auth, recAdmin, wrap(async (req, res) => {
    const mode = req.body.mode === "token" ? "token" : "room";
    const chId = String(req.body.chId || "");
    if (!/^\d{5,25}$/.test(chId)) return res.status(400).json({ error: "اختر روم صوتي" });
    const token = mode === "token" ? String(req.body.token || "").trim() : "";
    if (mode === "token" && (token.length < 50 || token.length > 200 || /\s/.test(token))) return res.status(400).json({ error: "التوكن غير صحيح" });
    const r = await callRecBot("rec_create", { mode, chId, token, ...recWho(req) }, 90000);
    await panelLog(req, "إنشاء بوت تسجيل رومات", (mode === "token" ? "🔑 بوت بتوكن: " + (r.botTag || "") : "🔊 البوت الأساسي") + "\n🎙️ الروم: " + (r.name || chId), { targetId: chId, targetTag: r.name || chId });
    res.json({ ok: true, ...r, token: undefined });
}));
app.delete("/api/rec/:id", auth, recAdmin, wrap(async (req, res) => {
    const id = String(req.params.id || "");
    if (!/^[\w-]{1,40}$/.test(id)) return res.status(400).json({ error: "معرّف غير صحيح" });
    const r = await callRecBot("rec_delete", { id, ...recWho(req) }, 60000);
    await panelLog(req, r && r.reset ? "إرجاع بوت التسجيل للروم الافتراضي" : "حذف بوت تسجيل رومات", "المعرّف: " + id);
    res.json({ ok: true });
}));

app.post("/api/rec/:id/pause", auth, recAdmin, wrap(async (req, res) => {
    const id = String(req.params.id || "");
    if (!/^[\w-]{1,40}$/.test(id)) return res.status(400).json({ error: "معرّف غير صحيح" });
    const paused = !!(req.body && req.body.paused);
    await callRecBot("rec_pause", { id, paused, ...recWho(req) }, 60000);
    await panelLog(req, paused ? "إيقاف بوت تسجيل رومات" : "تشغيل بوت تسجيل رومات", "المعرّف: " + id);
    res.json({ ok: true, paused });
}));
app.post("/api/rec/:id/dist", auth, recAdmin, wrap(async (req, res) => {
    const id = String(req.params.id || "");
    if (!/^[\w-]{1,40}$/.test(id)) return res.status(400).json({ error: "معرّف غير صحيح" });
    const on = !!(req.body && req.body.on);
    await callRecBot("rec_dist", { id, on, ...recWho(req) }, 60000);
    await panelLog(req, on ? "إدخال بوت تسجيل بالتوزيع" : "إخراج بوت تسجيل من التوزيع", "المعرّف: " + id);
    res.json({ ok: true, on });
}));
app.post("/api/rec/:id/ops", auth, recAdmin, wrap(async (req, res) => {
    const id = String(req.params.id || "");
    if (!/^[\w-]{1,40}$/.test(id)) return res.status(400).json({ error: "معرّف غير صحيح" });
    const on = !!(req.body && req.body.on);
    await callRecBot("rec_ops", { id, on, ...recWho(req) }, 90000);
    await panelLog(req, on ? "تعيين بوت مركز العمليات" : "إلغاء بوت مركز العمليات", "المعرّف: " + id);
    res.json({ ok: true, on });
}));
app.post("/api/rec/:id/channel", auth, recAdmin, wrap(async (req, res) => {
    const id = String(req.params.id || ""), chId = String((req.body && req.body.chId) || "");
    if (!/^[\w-]{1,40}$/.test(id)) return res.status(400).json({ error: "معرّف غير صحيح" });
    if (!/^\d{5,25}$/.test(chId)) return res.status(400).json({ error: "اختر روم صوتي" });
    const r = await callRecBot("rec_setchan", { id, chId, ...recWho(req) }, 60000);
    await panelLog(req, "تعيين روم لبوت تسجيل", "المعرّف: " + id + "\n🎙️ الروم: " + (r.name || chId), { targetId: chId, targetTag: r.name || chId });
    res.json({ ok: true, ...r });
}));

// ── استماع مباشر لبوت التسجيل: الجلسات الجارية الحين + معلومات الروم + بث الصوت الحي ──
app.get("/api/rec/live", auth, wrap(async (req, res) => {
    const list = await vListSess({ endedAt: null, startedAt: { $gte: new Date(Date.now() - 12 * 3600 * 1000) } }, "sid chId chName startedAt lastAt", 20);
    res.json({ sessions: list.map(d => ({ sid: d.sid, chId: d.chId || null, chName: d.chName || "", startedAt: new Date(d.startedAt).getTime(), lastAt: d.lastAt ? new Date(d.lastAt).getTime() : null })) });
}));
app.get("/api/rec/sessions", auth, wrap(async (req, res) => {
    const q = { startedAt: { $gte: new Date(Date.now() - 7 * 864e5) } };
    const list = await vListSess(q, "sid chName startedAt endedAt lastAt chunks stays", 60);
    const now = Date.now();
    const out = list.map(d => {
        const live = !d.endedAt && d.lastAt && now - new Date(d.lastAt).getTime() < 180000;
        const uids = new Set(), inside = new Set();
        (d.stays || []).forEach(x => { if (x.bot) return; uids.add(String(x.uid)); if (!x.end) inside.add(String(x.uid)); });
        return { sid: d.sid, chName: d.chName || "", startedAt: new Date(d.startedAt).getTime(), endedAt: d.endedAt ? new Date(d.endedAt).getTime() : null, lastAt: d.lastAt ? new Date(d.lastAt).getTime() : null, live: !!live, users: live ? inside.size : uids.size, hasAudio: (d.chunks || 0) > 0 };
    }).filter(x => x.live || x.hasAudio);   // كل الأعضاء يشوفون المباشر + التسجيلات المنتهية ويسمعونها
    res.json({ sessions: out, canPlay: true });
}));
app.get("/api/rec/live/:sid/info", auth, wrap(async (req, res) => {
    const sid = String(req.params.sid || "");
    if (!/^[\w-]{4,60}$/.test(sid)) return res.status(400).json({ error: "جلسة غير صحيحة" });
    const fs_ = await vFindSess(sid, "chId chName startedAt endedAt lastAt stays speech mutes");
    const d = fs_ && fs_.d;
    if (!d) return res.status(404).json({ error: "الجلسة غير موجودة" });
    const now = Date.now(), last = {}, people = {};
    (d.speech || []).forEach(e => { if (Array.isArray(e) && e.length >= 3) { const u = String(e[0]), t = Number(e[2]); if (!last[u] || t >= last[u].t) last[u] = { on: e[1] === 1, t }; } });
    (d.stays || []).forEach(x => {
        if (x.bot) return;   // بدون بوتات
        const u = String(x.uid);
        if (!people[u]) people[u] = { uid: u, name: x.name || x.tag || u, avatar: x.avatar || null, inside: false };
        if (!x.end) people[u].inside = true;
    });
    const mlast = {};
    (d.mutes || []).forEach(e => { if (Array.isArray(e) && e.length >= 3) { const u = String(e[0]), t = Number(e[2]); if (!mlast[u] || t >= mlast[u].t) mlast[u] = { m: e[1] === 1, t }; } });
    const list = Object.values(people).filter(x => x.inside).map(x => {
        const speaking = !!(last[x.uid] && last[x.uid].on && now - last[x.uid].t < 30000);
        const mic = speaking ? "open" : (mlast[x.uid] ? (mlast[x.uid].m ? "muted" : "open") : null);   // null = تسجيل قديم بدون بيانات المايك
        return { uid: x.uid, name: x.name, avatar: x.avatar, speaking, mic };
    });
    res.json({ chId: d.chId || null, chName: d.chName || "", ended: !!d.endedAt, people: list });
}));
// ⚡ بث مباشر شبه فوري: حزم Opus خام [طول 2 بايت][حزمة] — المتصفح يفك ترميزها ويشغّلها بـ Web Audio (بدون مخزن المتصفح الكبير)
//   الجديد يوصل من الـchange stream لحظة كتابته، وفيه فحص احتياطي لو القاعدة ما تدعمه. علامة نهاية الجلسة: FF FF
app.get("/api/rec/live/:sid/raw", auth, wrap(async (req, res) => {
    const sid = String(req.params.sid || "");
    if (!/^[\w-]{4,60}$/.test(sid)) return res.status(400).end();
    const fs_ = await vFindSess(sid, "_id");
    if (!fs_) return res.status(404).end();
    const db = fs_.db;
    res.status(200).set({ "Content-Type": "application/octet-stream", "Cache-Control": "no-store, no-transform", Connection: "keep-alive", "X-Accel-Buffering": "no" });
    res.flushHeaders?.();
    try { req.socket.setNoDelay(true); req.socket.setTimeout(0); } catch { }
    let closed = false, last = -1, csOk = false, cs = null, lastSend = Date.now(), ended = false;
    const write = b => { try { res.write(b); lastSend = Date.now(); } catch { closed = true; } };
    const cleanup = () => { closed = true; try { if (cs) cs.close().catch(() => { }); } catch { } };
    req.on("close", cleanup);
    write(Buffer.from([0, 0]));   // نبضة فورية: المتصفح يعرف إن الاتصال انفتح (وتكسر أي تخزين مؤقت بالاستضافة)
    try {   // نبدأ من الحاضر دائماً (ما نرجع للكلام القديم)
        const lt = await db.Live.findOne({ sid }).sort({ seq: -1 }).select("seq").lean();
        last = lt ? lt.seq : -1;
    } catch { }
    try {
        cs = db.Live.watch([{ $match: { operationType: "insert", "fullDocument.sid": sid } }]);
        csOk = true;
        cs.on("change", ev => { const d = ev && ev.fullDocument; if (d && d.seq > last) { last = d.seq; write(binBin(d.data)); } });
        cs.on("error", () => { csOk = false; });
        cs.on("close", () => { csOk = false; });
    } catch { csOk = false; }
    let tick = 0, lastPoll = 0;
    while (!closed) {
        try {
            const now = Date.now();
            if (now - lastPoll >= (csOk ? 400 : 60)) {   // فحص احتياطي (يلقط أي قطعة ضاعت، أو هو الأساس لو الـchange stream ما اشتغل)
                lastPoll = now;
                const parts = await db.Live.find({ sid, seq: { $gt: last } }).sort({ seq: 1 }).limit(200).select("data seq").lean();
                for (const c of parts) { if (c.seq > last) { last = c.seq; write(binBin(c.data)); } }
            }
            if (Date.now() - lastSend > 2000) write(Buffer.from([0, 0]));   // نبضة تبقي الاتصال حي
            if (++tick % 40 === 0) {
                const sd = await db.Sess.findOne({ sid }).select("endedAt").lean();
                if (!sd || sd.endedAt) { ended = true; break; }
            }
        } catch (e) { console.error("rec live raw:", e.message); }
        await new Promise(r => setTimeout(r, 25));
    }
    if (ended) write(Buffer.from([0xFF, 0xFF]));
    cleanup();
    try { res.end(); } catch { }
}));
// بث صوتي حي (Ogg Opus مستمر): البوت يكتب القطع بقاعدة البيانات، وهنا نقرأ الجديد أول بأول ونرسله للمتصفح (احتياطي للمتصفحات القديمة)
app.get("/api/rec/live/:sid/stream", auth, wrap(async (req, res) => {
    const sid = String(req.params.sid || "");
    if (!/^[\w-]{4,60}$/.test(sid)) return res.status(400).end();
    const fs_ = await vFindSess(sid, "_id");
    if (!fs_) return res.status(404).end();
    const db = fs_.db;
    res.status(200).set({ "Content-Type": "audio/ogg", "Cache-Control": "no-store, no-transform", Connection: "keep-alive", "X-Accel-Buffering": "no" });
    res.flushHeaders?.();
    try { req.socket.setNoDelay(true); req.socket.setTimeout(0); } catch { }
    let closed = false;
    req.on("close", () => { closed = true; });
    const rd = new OggOpusReader();
    let w = null, lastSeq = null, t0 = 0, sentMs = 0, lastData = Date.now(), tick = 0;
    const begin = Date.now(), sleep = ms => new Promise(r => setTimeout(r, ms));
    while (!closed && Date.now() - begin < 6 * 3600 * 1000) {
        try {
            if (!w) {   // الهيدر من أول قطعة بالجلسة
                const f = await db.Chunk.findOne({ sid, uid: null }).sort({ seq: 1 }).select("data").lean();
                if (f) { const hr = new OggOpusReader(); hr.push(binOf(f.data)); if (hr.head) { w = new OggOpusWriter(hr.head); res.write(w.headers()); t0 = Date.now(); } }
            }
            if (w) {
                // نبدأ دائماً من الحاضر (ما نرجع للكلام القديم أبداً — هذا اللي كان يسبب تكرار الكلام)، وبعدها نكمل من آخر قطعة وصلت
                if (lastSeq == null) {
                    const lt = await db.Chunk.findOne({ sid, uid: null }).sort({ seq: -1 }).select("seq").lean();
                    lastSeq = lt ? lt.seq : -1;
                }
                const parts = await db.Chunk.find({ sid, uid: null, seq: { $gt: lastSeq } }).sort({ seq: 1 }).select("data seq").lean();
                if (parts.length) {
                    lastSeq = parts[parts.length - 1].seq;
                    const pk = [];
                    for (const c of parts) for (const x of rd.push(c.data)) pk.push(x);
                    // لو الستريم متقدّم عن الوقت الحقيقي نحذف حزم الصمت من القطعة (يمنع تراكم التأخير) — الكلام نفسه ما ينحذف أبداً
                    let ahead = sentMs - ((Date.now() - t0) + 300);
                    const keep = [];
                    for (const x of pk) {
                        if (ahead > 500 && x.length <= 6) continue;
                        keep.push(x); ahead += opusSamples(x) / 48;
                    }
                    if (keep.length) { res.write(w.audio(keep)); for (const x of keep) sentMs += opusSamples(x) / 48; lastData = Date.now(); }
                }
                // نبقي الستريم ماشي بالوقت الحقيقي: لو ما فيه كلام نرسل صمت (عشان المتصفح ما يوقف ولا الاتصال ينقطع)
                const lag = (Date.now() - t0) + 300 - sentMs;
                if (lag >= 100) { const n = Math.floor(lag / 20); res.write(w.audio(Array(n).fill(SILENCE_PKT))); sentMs += n * 20; }
            }
            if (++tick % 8 === 0) {
                const sd = await db.Sess.findOne({ sid }).select("endedAt").lean();
                if (!sd || (sd.endedAt && Date.now() - lastData > 4000) || Date.now() - lastData > 30 * 60 * 1000) break;
            }
        } catch (e) { console.error("rec live stream:", e.message); }
        await sleep(250);
    }
    try { res.end(); } catch { }
}));

// ══════════════════════════════════════════════════════════════════════════
// 🎤 تحدث — صوتك من المتصفح يطلع من بوت التسجيل داخل الروم (لصاحب الصفحة فقط)
//   المتصفح يرسل صوت PCM كل 100ms ← هنا نخزّنه بالقاعدة (CyberTalkChunk) ← البوت يقرأه ويشغّله بالروم
//   حالة التشغيل (جاهز / خطأ) يكتبها البوت بجدول CyberTalkState
// ══════════════════════════════════════════════════════════════════════════
const TalkChunk = mongoose.model("CyberTalkChunk", new mongoose.Schema({
    sid: { type: String, index: true }, tid: String, seq: Number, rate: Number, end: Boolean, data: Buffer,
    createdAt: { type: Date, default: Date.now, expires: 90 },
}, { minimize: false }));
TalkChunk.schema.index({ sid: 1, tid: 1, seq: 1 });
const TalkState = mongoose.model("CyberTalkState", new mongoose.Schema({
    _id: String, tid: String, state: String, msg: String, at: { type: Date, default: Date.now, expires: 600 },
}, { minimize: false }));
// تحقق خفيف لطلبات الصوت الكثيرة (الفحص الكامل يصير عند البدء)
const talkAuth = wrap(async (req, res, next) => {
    const u = req.session.user;
    if (!u) return res.status(401).json({ error: "سجّل دخولك" });
    if (!canTalkUser(u)) return res.status(403).json({ error: "التحدث للقائد والنائب فقط" });
    next();
});
const talkSid = req => { const s = String(req.params.sid || ""); return /^[\w-]{4,60}$/.test(s) ? s : null; };
const talkTid = req => { const t = String(req.query.tid || ""); return /^[a-f0-9]{12}$/.test(t) ? t : null; };
app.post("/api/rec/talk/:sid/start", auth, talkOnly, wrap(async (req, res) => {
    const sid = talkSid(req);
    if (!sid) return res.status(400).json({ error: "جلسة غير صحيحة" });
    const fsT = await vFindSess(sid, "_id", { endedAt: null });
    const s = fsT && fsT.d;
    if (!s) return res.status(404).json({ error: "الجلسة انتهت — ما فيه أحد بالروم" });
    if (!(await botAlive())) return res.status(503).json({ error: "البوت غير متصل حالياً" });
    const tid = crypto.randomBytes(6).toString("hex");
    await TalkState.updateOne({ _id: sid }, { $set: { tid, state: "requested", msg: "", at: new Date() } }, { upsert: true });
    await TalkChunk.collection.insertOne({ sid, tid, seq: 0, rate: 24000, data: Buffer.alloc(0), createdAt: new Date() }, { writeConcern: { w: 1, j: false } });   // علامة بداية يلقطها البوت
    res.json({ tid });
}));
app.get("/api/rec/talk/:sid/state", auth, talkOnly, wrap(async (req, res) => {
    const sid = talkSid(req);
    if (!sid) return res.status(400).json({ error: "جلسة غير صحيحة" });
    const d = await TalkState.findById(sid).lean();
    res.json({ tid: d ? d.tid : null, state: d ? d.state : "none", msg: d ? d.msg : "" });
}));
app.post("/api/rec/talk/:sid/chunk", talkAuth, express.raw({ type: "*/*", limit: "64kb" }), wrap(async (req, res) => {
    const sid = talkSid(req), tid = talkTid(req), seq = parseInt(req.query.seq, 10);
    if (!sid || !tid || !(seq >= 1 && seq < 1e8)) return res.status(400).end();
    const body = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    if (body.length > 19200 || body.length % 2) return res.status(400).end();
    await TalkChunk.collection.insertOne({ sid, tid, seq, rate: req.query.rate === "48000" ? 48000 : 24000, data: body, createdAt: new Date() }, { writeConcern: { w: 1, j: false } });   // w:1 أسرع من majority   // body فاضي = نبضة «لسه شغّال» وأنت كاتم المايك
    res.status(204).end();
}));
app.post("/api/rec/talk/:sid/stop", talkAuth, express.raw({ type: "*/*", limit: "1kb" }), wrap(async (req, res) => {
    const sid = talkSid(req), tid = talkTid(req), seq = parseInt(req.query.seq, 10);
    if (!sid || !tid || !(seq >= 1 && seq < 1e8)) return res.status(400).end();
    await TalkChunk.collection.insertOne({ sid, tid, seq, end: true, data: Buffer.alloc(0), createdAt: new Date() }, { writeConcern: { w: 1, j: false } });
    res.status(204).end();
}));

// ── API: باندات الأعضاء (القديمة + الجديدة) — البوت يجمعها من ديسكورد وسجل التدقيق ──
app.get("/api/bans", auth, wrap(async (req, res) => {
    res.json(await callBot("bans", { force: req.query.refresh === "1" }, 90000));
}));
app.get("/api/bans/:id/history", auth, wrap(async (req, res) => {
    if (!/^\d{5,25}$/.test(req.params.id)) return res.status(400).json({ error: "آيدي غير صالح" });
    const ev = await Event.find({ cat: "ban", targetId: req.params.id }).sort({ createdAt: -1 }).limit(15).lean();
    res.json({ events: ev.map(e => ({ title: e.title, details: String(e.details || "").slice(0, 300), actorTag: e.actorTag, at: e.createdAt, act: e.data && e.data.act })) });
}));

// ── API: أعضاء الأمن السيبراني (للقائد والنائب فقط) ──
app.get("/api/members", auth, canMembers, wrap(async (req, res) => {
    const r = await callBot("members", { meId: req.session.user.id }, 60000);
    const panelDocs = await PanelMember.find({ _id: { $in: r.members.map(m => m.id) } }).lean();
    const panelMap = {}; panelDocs.forEach(d => panelMap[d._id] = d);
    const out = r.members.map(m => {
        const p = panelMap[m.id];
        const durationMin = (p && p.lastLoginAt && p.lastSeenAt) ? Math.max(1, Math.round((new Date(p.lastSeenAt) - new Date(p.lastLoginAt)) / 60000)) : null;
        return { id: m.id, tag: m.tag, avatar: m.avatar, rank: m.rank, mgr: mgrSet.has(m.id), lastLoginAt: p?.lastLoginAt || null, lastSeenAt: p?.lastSeenAt || null, durationMin };
    }).sort((a, b) => {
        const w = x => x === "leader" ? 0 : x === "deputy" ? 1 : 2;
        return w(a.rank) - w(b.rank) || (b.lastLoginAt ? new Date(b.lastLoginAt).getTime() : 0) - (a.lastLoginAt ? new Date(a.lastLoginAt).getTime() : 0);
    });
    res.json({ members: out, meRank: r.meRank });
}));
app.get("/api/members/:id/panel", auth, canMembers, wrap(async (req, res) => {
    if (!/^\d{5,25}$/.test(req.params.id)) return res.status(400).json({ error: "آيدي غير صالح" });
    const ev = await Event.find({ cat: "panel", actorId: req.params.id }).sort({ createdAt: -1 }).limit(40).lean();
    res.json({ events: ev.map(e => ({ title: e.title, details: String(e.details || "").slice(0, 200), at: e.createdAt })) });
}));
app.get("/api/members/:id/activity", auth, canMembers, wrap(async (req, res) => {
    if (!/^\d{5,25}$/.test(req.params.id)) return res.status(400).json({ error: "آيدي غير صالح" });
    res.json(await callBot("member_activity", { id: req.params.id }, 30000));
}));
app.post("/api/members/:id/dismiss", auth, full, wrap(async (req, res) => {
    if (req.params.id === req.session.user.id) return res.status(400).json({ error: "ما تقدر تفصل نفسك" });
    const r = await callBot("dismiss", { id: req.params.id, actorId: req.session.user.id, who: req.session.user.tag });
    applyAccess(r.id, null); // يظهر له فوراً إنه مفصول إذا كان فاتح الموقع
    await panelLog(req, "فصل من الأمن السيبراني", "العضو: " + r.tag, { targetId: r.id, targetTag: r.tag });
    res.json({ ok: true });
}));


// ══════════════════════════════════════════════════════════════════════════
// صفحة «الرومات» — لصاحب الصفحة فقط (نفس REC_ADMIN_ID)
// الموقع ما عنده أي توكن: كل شي ينفّذه البوت على استضافته عن طريق جدول CyberRecJob (نفس طريقة بوت تسجيل الرومات)
// أوامر البوت: chan_list / chan_messages / chan_delete_msg / chan_wipe  (الكود جاهز بملف bot_rooms_module.js)
// ══════════════════════════════════════════════════════════════════════════
const chId = v => /^\d{5,25}$/.test(String(v || ""));
app.get("/api/chans", auth, recAdmin, wrap(async (req, res) => res.json(await callRecBot("chan_list", recWho(req), 30000))));
app.get("/api/chans/:id/messages", auth, recAdmin, wrap(async (req, res) => {
    if (!chId(req.params.id)) return res.status(400).json({ error: "روم غير صحيح" });
    const before = chId(req.query.before) ? String(req.query.before) : "";
    res.json(await callRecBot("chan_messages", { id: req.params.id, before, ...recWho(req) }, 40000));
}));
app.delete("/api/chans/:id/messages/:mid", auth, recAdmin, wrap(async (req, res) => {
    if (!chId(req.params.id) || !chId(req.params.mid)) return res.status(400).json({ error: "معرّف غير صحيح" });
    await callRecBot("chan_delete_msg", { id: req.params.id, mid: req.params.mid, ...recWho(req) }, 30000);
    res.json({ ok: true });
}));
// حذف كل الرسائل = البوت ينشئ نسخة جديدة من الروم بنفس الإعدادات والصلاحيات والمكان، يحذف القديم، ويكتب فيها «تم حذف وإعادة هيكلة هذا الروم»
app.post("/api/chans/:id/wipe", auth, recAdmin, wrap(async (req, res) => {
    if (!chId(req.params.id)) return res.status(400).json({ error: "روم غير صحيح" });
    const r = await callRecBot("chan_wipe", { id: req.params.id, text: "تم حذف وإعادة هيكلة هذا الروم", ...recWho(req) }, 90000);
    await panelLog(req, "حذف وإعادة هيكلة روم", "الروم: #" + (r.name || req.params.id) + (r.sent ? "" : "\n⚠️ تم، لكن ما انكتبت رسالة بالروم الجديد"), { targetId: r.newId || req.params.id, targetTag: r.name || "" });
    res.json({ ok: true, newId: r.newId, sent: !!r.sent });
}));

// ══════════════════════════════════════════════════════════════════════════
// إشعارات القيادة: نافذة منبثقة بالموقع فقط (بدون رسائل خاصة)
// ══════════════════════════════════════════════════════════════════════════
const clip = (t, n) => { t = String(t == null ? "" : t).trim(); return t.length > n ? t.slice(0, n - 1) + "…" : t; };
function noticePublic(n) {
    return { id: String(n._id), type: n.type, eventId: n.eventId || null, eventTitle: n.eventTitle || "", eventDetails: n.eventDetails || "", subjectId: n.subjectId || null, subjectTag: n.subjectTag || "", reason: n.reason || "", senderId: n.senderId, senderTag: n.senderTag, senderAvatar: n.senderAvatar || "", createdAt: n.createdAt, canAllow: n.type === "op" && n.rule === "new_account" && !n.allowedBy };
}
async function createNotice(fields) {
    const rec = (await Access.find({ level: "full" }).select("_id").lean()).map(d => String(d._id)).filter(id => id !== fields.senderId);
    if (!rec.length) { const e = new Error("ما لقيت قائد أو نائب مسجّلين بالنظام"); e.status = 503; throw e; }
    const n = await Notice.create({ ...fields, recipients: rec });
    const pub = noticePublic(n);
    rec.forEach(id => pushToUser(id, "notice", pub));      // نافذة منبثقة فورية لمن هو فاتح الموقع
    const dm = { skipped: true };
    Notice.updateOne({ _id: n._id }, { $set: { dm } }).catch(() => {});
    return { n, dm, to: rec.length };
}
// إرسال إشعار مباشر لأشخاص محددين (منبثق + خاص) بدون تحديد القيادة تلقائياً
async function createDirect(fields, rec) {
    const n = await Notice.create({ ...fields, recipients: rec });
    const pub = noticePublic(n);
    rec.forEach(id => pushToUser(id, "notice", pub));
    const dm = { skipped: true };
    Notice.updateOne({ _id: n._id }, { $set: { dm } }).catch(() => {});
    return { n, dm };
}
const minLabel = m => { m = Number(m) || 0; return m % 1440 === 0 && m ? (m / 1440) + " يوم" : (m % 60 === 0 && m ? (m / 60) + " ساعة" : m + " دقيقة"); };
function taskPublic(t) {
    const due = t.dueAt ? new Date(t.dueAt).getTime() : null;
    return { id: String(t._id), text: t.text, minutes: t.minutes, status: t.status, assignerId: t.assignerId, assignerTag: t.assignerTag, assignerAvatar: t.assignerAvatar || "", targetId: t.targetId, targetTag: t.targetTag, ackAt: t.ackAt ? new Date(t.ackAt).getTime() : null, dueAt: due, doneAt: t.doneAt ? new Date(t.doneAt).getTime() : null, createdAt: t.createdAt, cancelledBy: t.cancelledBy || null, overdue: t.status === "active" && due != null && due < Date.now() };
}
const noticeCool = new Map();
// عضو يرسل إشعار للقيادة عن عملية مشبوهة
app.post("/api/notices/op", auth, wrap(async (req, res) => {
    const me = req.session.user;
    if (me.level === "full") return res.status(400).json({ error: "أنت من القيادة — ما تحتاج ترسل إشعار" });
    const id = String(req.body.eventId || "");
    if (!mongoose.isValidObjectId(id)) return res.status(400).json({ error: "عملية غير صحيحة" });
    const e = await Event.findById(id).select("title details kind actorTag actorId rule targetId targetTag data.watch").lean();
    if (!e) return res.status(404).json({ error: "العملية غير موجودة" });
    if (e.kind !== "suspicious" && !(e.data && e.data.watch)) return res.status(400).json({ error: "الإشعار للعمليات المشبوهة فقط" });
    const ck = me.id + "|" + id;
    if (Date.now() - (noticeCool.get(ck) || 0) < 60000) return res.status(429).json({ error: "أرسلت إشعار لهذي العملية قبل شوي — انتظر دقيقة" });
    noticeCool.set(ck, Date.now());
    const subj = e.targetId ? { id: e.targetId, tag: e.targetTag } : { id: e.actorId, tag: e.actorTag };
    const r = await createNotice({ type: "op", rule: e.rule || null, subjectId: subj.id || null, subjectTag: clip(subj.tag, 60), eventId: id, eventTitle: clip(e.title, 200), eventDetails: clip(e.details, 600), senderId: me.id, senderTag: me.tag, senderAvatar: me.avatar });
    await panelLog(req, "إشعار القيادة عن عملية مشبوهة", "العملية: " + e.title);
    res.json({ ok: true, to: r.to, dm: r.dm });
}));
// مسؤول الأفراد يرفع إشعار عن عضو (تأخر / مخالفة ...) للقائد والنائب
app.post("/api/notices/member", auth, wrap(async (req, res) => {
    const me = req.session.user;
    if (me.level !== "mgr") return res.status(403).json({ error: "هذا الإجراء لمسؤول أفراد الأمن السيبراني فقط" });
    const mid = String(req.body.memberId || "");
    if (!/^\d{5,25}$/.test(mid)) return res.status(400).json({ error: "آيدي غير صالح" });
    if (mid === me.id) return res.status(400).json({ error: "ما تقدر ترفع إشعار على نفسك" });
    const reason = String(req.body.reason || "").trim();
    if (reason.length < 3) return res.status(400).json({ error: "اكتب سبب الإشعار" });
    const acc = await Access.findById(mid).lean();
    if (!acc || !acc.level) return res.status(404).json({ error: "هذا الشخص مو من أفراد الأمن السيبراني" });
    if (acc.level === "full") return res.status(400).json({ error: "ما تقدر ترفع إشعار على القيادة" });
    const ck = me.id + "|m|" + mid;
    if (Date.now() - (noticeCool.get(ck) || 0) < 30000) return res.status(429).json({ error: "أرسلت إشعار عن هذا العضو قبل شوي" });
    noticeCool.set(ck, Date.now());
    const pm = await PanelMember.findById(mid).lean();
    const subjectTag = clip((pm && pm.tag) || req.body.tag || mid, 60);
    const r = await createNotice({ type: "member", subjectId: mid, subjectTag, reason: clip(reason, 600), senderId: me.id, senderTag: me.tag, senderAvatar: me.avatar });
    await panelLog(req, "إشعار القيادة عن عضو", "العضو: " + subjectTag + "\nالسبب: " + clip(reason, 300), { targetId: mid, targetTag: subjectTag });
    res.json({ ok: true, to: r.to, dm: r.dm });
}));
// إشعارات القيادة اللي ما انشافت (تنعرض أول ما يفتح الموقع)
// ═══ القائد والنائب: إشعار أو مهمة لعضو ═══
app.post("/api/members/:id/notify", auth, full, wrap(async (req, res) => {
    const me = req.session.user, id = req.params.id;
    if (!/^\d{5,25}$/.test(id)) return res.status(400).json({ error: "آيدي غير صالح" });
    if (id === me.id) return res.status(400).json({ error: "ما تقدر ترسل لنفسك" });
    const kind = req.body.kind === "task" ? "task" : "notice";
    const text = String(req.body.text || "").trim();
    if (text.length < 3) return res.status(400).json({ error: kind === "task" ? "اكتب نص المهمة" : "اكتب نص الإشعار" });
    const acc = await Access.findById(id).lean();
    if (!acc || !acc.level) return res.status(404).json({ error: "هذا الشخص مو من أفراد الأمن السيبراني" });
    const pm = await PanelMember.findById(id).lean();
    const tag = clip((pm && pm.tag) || req.body.tag || id, 60);
    if (kind === "notice") {
        const r = await createDirect({ type: "lead", reason: clip(text, 1500), subjectId: id, subjectTag: tag, senderId: me.id, senderTag: me.tag, senderAvatar: me.avatar }, [id]);
        await panelLog(req, "إشعار من القيادة لعضو", "العضو: " + tag + "\nالنص: " + clip(text, 300), { targetId: id, targetTag: tag });
        return res.json({ ok: true, dm: r.dm });
    }
    const minutes = Math.round(Number(req.body.minutes));
    if (!(minutes >= 1 && minutes <= 10080)) return res.status(400).json({ error: "مدة المهمة من دقيقة إلى 7 أيام" });
    const t = await Task.create({ assignerId: me.id, assignerTag: me.tag, assignerAvatar: me.avatar, targetId: id, targetTag: tag, text: clip(text, 1500), minutes });
    pushToUser(id, "task", taskPublic(t));
    let dm = { skipped: true };
    await panelLog(req, "مهمة جديدة لعضو", "العضو: " + tag + " — المدة: " + minLabel(minutes) + "\nالمهمة: " + clip(text, 300), { targetId: id, targetTag: tag });
    res.json({ ok: true, task: taskPublic(t), dm });
}));
app.get("/api/tasks/mine", auth, wrap(async (req, res) => {
    const list = await Task.find({ targetId: req.session.user.id, status: { $in: ["pending", "active"] } }).sort({ createdAt: 1 }).limit(20).lean();
    res.json({ now: Date.now(), tasks: list.map(taskPublic) });
}));
app.get("/api/tasks", auth, full, wrap(async (req, res) => {
    const list = await Task.find({ createdAt: { $gte: new Date(Date.now() - 3 * 864e5) } }).sort({ createdAt: -1 }).limit(60).lean();
    res.json({ now: Date.now(), tasks: list.map(taskPublic) });
}));
app.post("/api/tasks/:id/ack", auth, wrap(async (req, res) => {
    const me = req.session.user;
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: "مهمة غير صحيحة" });
    const t0 = await Task.findOne({ _id: req.params.id, targetId: me.id, status: "pending" }).lean();
    if (!t0) return res.status(409).json({ error: "المهمة مو متاحة (انلغت أو انستلمت)" });
    const now = Date.now();
    const t = await Task.findOneAndUpdate({ _id: t0._id, status: "pending" }, { $set: { status: "active", ackAt: new Date(now), dueAt: new Date(now + t0.minutes * 60000) } }, { new: true }).lean();
    if (!t) return res.status(409).json({ error: "المهمة مو متاحة" });
    pushToUser(t.assignerId, "taskupd", { ev: "ack", toAssigner: true, targetTag: t.targetTag, id: String(t._id) });
    pushToUser(t.targetId, "taskupd", { ev: "ack", id: String(t._id) });
    res.json({ ok: true, task: taskPublic(t), now });
}));
app.post("/api/tasks/:id/done", auth, wrap(async (req, res) => {
    const me = req.session.user;
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: "مهمة غير صحيحة" });
    const t = await Task.findOneAndUpdate({ _id: req.params.id, targetId: me.id, status: "active" }, { $set: { status: "done", doneAt: new Date() } }, { new: true }).lean();
    if (!t) return res.status(409).json({ error: "المهمة مو متاحة" });
    const late = t.doneAt.getTime() - new Date(t.dueAt).getTime();
    const det = late > 0 ? "⚠️ أُنجزت متأخرة بـ " + (late >= 3600000 ? Math.floor(late / 3600000) + " ساعة و" : "") + Math.max(1, Math.round((late % 3600000) / 60000)) + " دقيقة" : "✅ أُنجزت في الوقت (المدة: " + minLabel(t.minutes) + ")";
    await createDirect({ type: "taskdone", reason: t.text, eventDetails: det, subjectId: t.targetId, subjectTag: t.targetTag, senderId: t.targetId, senderTag: t.targetTag, senderAvatar: me.avatar }, [t.assignerId]);
    pushToUser(t.targetId, "taskupd", { ev: "done", id: String(t._id) });
    res.json({ ok: true });
}));
app.post("/api/tasks/:id/cancel", auth, full, wrap(async (req, res) => {
    const me = req.session.user;
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: "مهمة غير صحيحة" });
    const t = await Task.findOneAndUpdate({ _id: req.params.id, status: { $in: ["pending", "active"] } }, { $set: { status: "cancelled", cancelledBy: me.tag } }, { new: true }).lean();
    if (!t) return res.status(409).json({ error: "المهمة مو متاحة للإلغاء" });
    pushToUser(t.targetId, "taskupd", { ev: "cancel", toTarget: true, id: String(t._id) });
    pushToUser(t.assignerId, "taskupd", { ev: "cancel", id: String(t._id) });
    await panelLog(req, "إلغاء مهمة", "العضو: " + t.targetTag + "\nالمهمة: " + clip(t.text, 200), { targetId: t.targetId, targetTag: t.targetTag });
    res.json({ ok: true });
}));

// القيادة تسمح للعضو اللي أرسل الإشعار بالتعامل مع الحالة (فقط لعمليات «حساب جديد») — يوصله رسالة «ضع العضو في روم الأعضاء المشتبه بهم»
app.post("/api/notices/:id/allow", auth, full, wrap(async (req, res) => {
    const me = req.session.user;
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: "إشعار غير صحيح" });
    const n = await Notice.findById(req.params.id).lean();
    if (!n || n.type !== "op" || n.rule !== "new_account") return res.status(404).json({ error: "هذا الإشعار ما يدعم السماح" });
    if (!(n.recipients || []).includes(me.id)) return res.status(403).json({ error: "هذا الإشعار مو موجّه لك" });
    const upd = await Notice.findOneAndUpdate({ _id: n._id, allowedBy: null }, { $set: { allowedBy: me.id, allowedByTag: me.tag, allowedAt: new Date() }, $addToSet: { seenBy: me.id } }, { new: true });
    if (!upd) return res.status(409).json({ error: "تم السماح لهذي الحالة قبل من " + (n.allowedByTag || "القيادة") });
    const a = await Notice.create({ type: "allow", eventId: n.eventId, eventTitle: n.eventTitle, subjectId: n.subjectId, subjectTag: n.subjectTag, senderId: me.id, senderTag: me.tag, senderAvatar: me.avatar, recipients: [n.senderId] });
    pushToUser(n.senderId, "notice", noticePublic(a));
    let dm = { skipped: true };
    Notice.updateOne({ _id: a._id }, { $set: { dm } }).catch(() => {});
    await panelLog(req, "السماح للعضو بالتعامل مع حالة", "العضو المشتبه: " + (n.subjectTag || "—") + " — المسموح له: " + n.senderTag, { targetId: n.senderId, targetTag: n.senderTag });
    res.json({ ok: true, dm });
}));
app.get("/api/notices/pending", auth, wrap(async (req, res) => {
    const me = req.session.user.id;
    const list = await Notice.find({ recipients: me, seenBy: { $ne: me }, createdAt: { $gte: new Date(Date.now() - 7 * 864e5) } }).sort({ createdAt: 1 }).limit(20).lean();
    res.json({ notices: list.map(noticePublic) });
}));
app.post("/api/notices/:id/seen", auth, wrap(async (req, res) => {
    if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: "إشعار غير صحيح" });
    await Notice.updateOne({ _id: req.params.id }, { $addToSet: { seenBy: req.session.user.id } });
    res.json({ ok: true });
}));

// ══════════════════════════════════════════════════════════════════════════
// مراقبة إشارات البوت من القاعدة: تحديث اللوق لحظياً + تغيّر صلاحيات الأعضاء
// ══════════════════════════════════════════════════════════════════════════
let sigInit = false, lastChanged = null, lastAccessPulse = null, sigBusy = false;
const accessSeen = new Map();
async function syncAccessFromDb() {
    const docs = await Access.find().lean();
    const now = new Map(docs.map(d => [d._id, d.level || null]));
    if (sigInit) for (const [uid, lv] of now) { if ((accessSeen.has(uid) ? accessSeen.get(uid) : null) !== lv) applyAccess(uid, lv); }
    accessSeen.clear(); now.forEach((v, k) => accessSeen.set(k, v));
}
async function pollBotSignals() {
    if (sigBusy) return;
    sigBusy = true;
    try {
        const ms = await StatMeta.find({ _id: { $in: ["changed", "accessChanged"] } }).lean();
        const val = id => { const m = ms.find(x => x._id === id); return m ? m.value : null; };
        const ch = val("changed"), ac = val("accessChanged");
        if (sigInit && ch !== lastChanged) broadcastChanged();
        lastChanged = ch;
        if (!sigInit || ac !== lastAccessPulse) { lastAccessPulse = ac; await syncAccessFromDb(); }
        sigInit = true;
    } catch (e) { console.error("pollBotSignals:", e.message); }
    finally { sigBusy = false; }
}

// ══════════════════════════════════════════════════════════════════════════
// 👁️ المراقبة + 📂 رفع تحقيق — قائد/نائب مباشرة، والأعضاء طلب يرجع للقيادة السيبرانية
// ══════════════════════════════════════════════════════════════════════════
const watchWho = req => ({ byId: req.session.user.id, byTag: req.session.user.tag });
app.get("/api/watch", auth, wrap(async (req, res) => {
    if (req.session.user.level !== "full") return res.json({ canManage: false });
    const [list, reqs] = await Promise.all([Watch.find().sort({ addedAt: -1 }).lean(), WatchReq.find({ status: "pending" }).sort({ createdAt: -1 }).lean()]);
    res.json({
        canManage: true,
        list: list.map(w => ({ id: String(w._id), tag: w.tag, avatar: w.avatar || "", addedByTag: w.addedByTag || "", addedAt: w.addedAt, lastActiveAt: w.lastActiveAt || w.addedAt, note: w.note || "" })),
        reqs: reqs.map(r => ({ id: String(r._id), userId: r.userId, userTag: r.userTag, userAvatar: r.userAvatar || "", byTag: r.byTag, createdAt: r.createdAt })),
    });
}));
app.post("/api/watch", auth, wrap(async (req, res) => {
    const me = req.session.user, target = String((req.body && req.body.target) || "").trim();
    if (target.length < 2 || target.length > 100) return res.status(400).json({ error: "اكتب يوزر أو آيدي الشخص" });
    const request = me.level !== "full";
    const r = await callBot("watch_add", { target, request, ...watchWho(req) }, 30000);
    if (request) {
        await createNotice({ type: "member", subjectId: r.id, subjectTag: clip(r.tag, 60), reason: "طلب تعيين تحت المراقبة — اعتمده من زر «تعيين شخص تحت المراقبة» ← تبويب الطلبات", senderId: me.id, senderTag: me.tag, senderAvatar: me.avatar });
        await panelLog(req, "طلب مراقبة عضو", "الشخص: " + r.tag, { targetId: r.id, targetTag: r.tag });
    } else await panelLog(req, "تعيين عضو تحت المراقبة", "الشخص: " + r.tag, { targetId: r.id, targetTag: r.tag });
    res.json({ ok: true, requested: request, tag: r.tag });
}));
app.post("/api/watch/:id/remove", auth, full, wrap(async (req, res) => {
    if (!/^\d{5,25}$/.test(req.params.id)) return res.status(400).json({ error: "آيدي غير صالح" });
    await callBot("watch_remove", { id: req.params.id, ...watchWho(req) }, 30000);
    res.json({ ok: true });
}));
app.post("/api/watch/req/:rid/decide", auth, full, wrap(async (req, res) => {
    if (!mongoose.isValidObjectId(req.params.rid)) return res.status(400).json({ error: "طلب غير صحيح" });
    const r = await callBot("watch_req_decide", { rid: req.params.rid, approve: !!(req.body && req.body.approve), ...watchWho(req) }, 30000);
    await panelLog(req, r.approved ? "اعتماد طلب مراقبة" : "رفض طلب مراقبة", "الشخص: " + (r.tag || ""));
    res.json({ ok: true, approved: r.approved });
}));
// أعماله كاملة بالسيرفر (كل العمليات اللي هو منفّذها أو عليه)
app.get("/api/watch/:id/events", auth, full, wrap(async (req, res) => {
    const id = req.params.id;
    if (!/^\d{5,25}$/.test(id)) return res.status(400).json({ error: "آيدي غير صالح" });
    const events = await Event.find({ $or: [{ "data.watchId": id }, { actorId: id }, { targetId: id }] }).sort({ createdAt: -1 }).limit(200).select("-data.messages").lean();
    res.json({ events });
}));
app.post("/api/watch/events/:eid/punish", auth, full, wrap(async (req, res) => {
    if (!mongoose.isValidObjectId(req.params.eid)) return res.status(400).json({ error: "عملية غير صحيحة" });
    const b = req.body || {};
    const r = await callBot("watch_punish", { eventId: req.params.eid, action: String(b.action || ""), minutes: Number(b.minutes) || 0, reason: clip(b.reason, 200), ...watchWho(req) }, 45000);
    res.json({ ok: true, msg: r.msg });
}));
app.post("/api/watch/events/:eid/high", auth, full, wrap(async (req, res) => {
    if (!mongoose.isValidObjectId(req.params.eid)) return res.status(400).json({ error: "عملية غير صحيحة" });
    await callBot("watch_high", { eventId: req.params.eid, ...watchWho(req) }, 30000);
    res.json({ ok: true });
}));
// 📂 رفع تحقيق: يتعبّى من الموقع ويوصل روم التحقيق بالديسكورد
app.post("/api/invest", auth, wrap(async (req, res) => {
    const me = req.session.user, b = req.body || {};
    const target = String(b.target || "").trim(), reason = clip(b.reason, 300), summary = clip(b.summary, 1500), evidence = clip(b.evidence, 1500);
    if (target.length < 2 || target.length > 100) return res.status(400).json({ error: "اكتب يوزر أو آيدي المعني بالتحقيق" });
    if (reason.length < 3) return res.status(400).json({ error: "اكتب سبب فتح الملف" });
    if (summary.length < 3) return res.status(400).json({ error: "اكتب ملخص الواقعة" });
    const when = b.when && !isNaN(Date.parse(b.when)) ? new Date(b.when).toISOString() : "";
    const r = await callBot("invest_create", { target, reason, summary, evidence, when, requesterId: me.id, requesterTag: me.tag }, 45000);
    await panelLog(req, "رفع ملف تحقيق", "رقم الملف: " + r.fileNo + "\nالمعني: " + (r.targetTag || target), { targetId: r.targetId, targetTag: r.targetTag });
    res.json({ ok: true, fileNo: r.fileNo, seq: r.seq });
}));

// ══════════════════════════════════════════════════════════════════════════
// نظام الخطر — زر لصاحب الصفحة فقط: يرسل «خطر — شخص مشبوه» للوق
// ══════════════════════════════════════════════════════════════════════════
const DANGER_ID = "1003511814140743825";
const dangerOnly = wrap(async (req, res, next) => {
    if (req.session.user.id !== DANGER_ID) return res.status(403).json({ error: "نظام الخطر مخصّص لصاحب الصفحة فقط" });
    next();
});
app.post("/api/danger", auth, dangerOnly, wrap(async (req, res) => {
    const text = String(req.body.text || "").trim().slice(0, 300) || "شخص مشبوه";
    const who = String(req.body.who || "").trim().slice(0, 200);
    const ev = await Event.create({
        kind: "suspicious", cat: "danger", rule: "danger_manual", key: "danger:" + Date.now(), severity: "high",
        title: "خطر",
        details: text + (who ? "\n" + who : ""),
        actorId: null, actorTag: null, targetId: null, targetTag: null,
        data: { act: "danger_manual", manual: true }, updatedAt: new Date(),
    });
    res.json({ ok: true, id: String(ev._id) });
}));

// ══════════════════════════════════════════════════════════════════════════
// إصلاح «بدون تسجيل»: أي عملية دخول/خروج من الروم المسجّل ما انربطت بجلسة تنربط بجلستها الحقيقية،
// وإذا ما فيه جلسة أصلاً تنبني لها جلسة توضيحية (مين دخل ومتى طلع) بدل ما تبقى «بدون تسجيل»
// ══════════════════════════════════════════════════════════════════════════
let healBusy = false;
async function healRecEvents() {
    if (healBusy) return;
    healBusy = true;
    let fixed = 0;
    try {
        const now = Date.now();
        const evs = await Event.find({ "data.recRoom": true, "data.sid": null, createdAt: { $gte: new Date(now - 29 * 864e5) } }).sort({ createdAt: 1 }).limit(300).lean();
        for (const e of evs) {
            try {
                const t = new Date(e.createdAt).getTime(), uid = e.actorId;
                if (!uid) continue;
                // 1) جلسة حقيقية موجودة وقت العملية؟
                let real = null;
                for (const vdb of VDBS) {
                    real = await vdb.Sess.findOne({
                        startedAt: { $lte: new Date(t + 120000) }, $or: [{ endedAt: null }, { endedAt: { $gte: new Date(t - 120000) } }], "stays.uid": uid,
                    }).sort({ startedAt: -1 }).select("sid").lean().catch(() => null);
                    if (real) break;
                }
                if (real) { await Event.updateOne({ _id: e._id }, { $set: { "data.sid": real.sid } }); fixed++; continue; }
                // 2) ما فيه جلسة: نستنى 3 دقايق (يمكن البوت يتأخر) وبعدها نبني جلسة توضيحية من عمليات الدخول/الخروج
                if (now - t < 180000) continue;
                const isIn = e.data && e.data.dir === "in";
                let tin = null, tout = null, partner = null;
                if (isIn) {
                    tin = t;
                    partner = await Event.findOne({ "data.recRoom": true, "data.dir": "out", actorId: uid, createdAt: { $gt: new Date(t), $lt: new Date(t + 12 * 3600 * 1000) } }).sort({ createdAt: 1 }).select("createdAt").lean();
                    tout = partner ? new Date(partner.createdAt).getTime() : t + 60000;
                } else {
                    tout = t;
                    partner = await Event.findOne({ "data.recRoom": true, "data.dir": "in", actorId: uid, createdAt: { $lt: new Date(t), $gt: new Date(t - 12 * 3600 * 1000) } }).sort({ createdAt: -1 }).select("createdAt").lean();
                    tin = partner ? new Date(partner.createdAt).getTime() : t - 60000;
                }
                const sid = "meta-" + Math.min(tin, tout) + "-" + uid;
                const rm = /الروم:\s*([^\n]+)/.exec(String(e.details || ""));
                await (await vdbActive()).Sess.updateOne({ sid }, { $setOnInsert: {
                    sid, chId: null, chName: rm ? rm[1].trim() : "الروم المسجّل", startedAt: new Date(tin), endedAt: new Date(tout), lastAt: new Date(tout),
                    chunks: 0, bytes: 0, pkts: 0, speech: [], speechN: 0, tracks: {},
                    stays: [{ uid, name: e.actorTag || uid, tag: e.actorTag || uid, avatar: null, start: tin, end: tout }],
                    dbg: "جلسة توضيحية: البوت ما كان يستقبل الصوت وقتها — فقط مين دخل ومتى طلع (بدون صوت)", dep: null, decErr: null,
                } }, { upsert: true });
                const ids = [e._id].concat(partner ? [partner._id] : []);
                await Event.updateMany({ _id: { $in: ids }, "data.sid": null }, { $set: { "data.sid": sid } });
                fixed += ids.length;
            } catch (x) { console.error("healRecEvents item:", x.message); }
        }
    } catch (e) { console.error("healRecEvents:", e.message); }
    finally { healBusy = false; }
    if (fixed) { console.log("🩹 ربط " + fixed + " عملية بتسجيل"); broadcastChanged({ src: "heal" }); }
}

function startSiteJobs() {
    // مهام انتهى وقتها بدون تسليم: ننبّه اللي كلّف بها
    setInterval(async () => {
        try {
            const due = await Task.find({ status: "active", dueAt: { $lt: new Date() }, overdueNotified: { $ne: true } }).limit(20).lean();
            for (const t of due) {
                const up = await Task.updateOne({ _id: t._id, overdueNotified: { $ne: true } }, { $set: { overdueNotified: true } });
                if (!up.modifiedCount) continue;
                await createDirect({ type: "taskdue", reason: t.text, eventDetails: "المدة: " + minLabel(t.minutes), subjectId: t.targetId, subjectTag: t.targetTag, senderId: t.targetId, senderTag: t.targetTag }, [t.assignerId]);
                pushToUser(t.targetId, "taskupd", { ev: "due", id: String(t._id) });
            }
        } catch (e) { console.error("task due:", e.message); }
    }, 30000);
    setInterval(() => refreshMgr(), 20000);
    refreshMgr(0);
    setInterval(pollBotSignals, 1500);
    pollBotSignals();
    // أرشفة الأسابيع المكتملة (كانت تتم من البوت — الحين من الموقع)
    setTimeout(healRecEvents, 15000);
    setInterval(healRecEvents, 2 * 60 * 1000);
    setTimeout(archiveWeeks, 8000);
    setInterval(archiveWeeks, 15 * 60 * 1000);
}

// ══════════════════════════════════════════════════════════════════════════
// 6) الواجهة (نفس تصميم موقع فلاش: نفس الألوان والأزرار والخط)
// ══════════════════════════════════════════════════════════════════════════
const CSS = String.raw`
:root { --bg1:#0a1628; --bg2:#0d1f3c; --panel:rgba(255,255,255,0.04); --border:rgba(59,130,246,0.25); --gold:#3b82f6; --gold-soft:#60a5fa; --green:#1d4ed8; --green2:#3b82f6; --red:#ef4444; --amber:#eab308; --text:#e2e8f0; --muted:#64748b; }
* { box-sizing:border-box; margin:0; padding:0; font-family:'Tajawal','Tahoma','Segoe UI',sans-serif; }
body { background:linear-gradient(135deg,#0a1628 0%,#0d1f3c 40%,#0a2744 70%,#0d3060 100%); color:var(--text); min-height:100vh; background-attachment:fixed; }
nav { background:rgba(5,15,30,0.95); backdrop-filter:blur(15px); border-bottom:1px solid rgba(59,130,246,0.3); padding:0 1.2rem; display:flex; align-items:center; justify-content:space-between; height:62px; position:sticky; top:var(--tbar-h,0px); z-index:900; gap:10px; }
.nav-start { display:flex; align-items:center; gap:12px; }
.logo { font-size:1.2rem; font-weight:900; background:linear-gradient(90deg,#3b82f6,#60a5fa,#93c5fd); -webkit-background-clip:text; -webkit-text-fill-color:transparent; letter-spacing:1px; white-space:nowrap; }
.nav-links { display:none !important; gap:0.3rem; list-style:none; }
.nav-links button { background:transparent; border:1px solid transparent; color:#94a3b8; padding:0.4rem 0.9rem; border-radius:8px; cursor:pointer; font-family:inherit; font-size:0.88rem; transition:all .2s; }
.nav-links button:hover, .nav-links button.on { background:rgba(59,130,246,0.2); border-color:#3b82f6; color:#60a5fa; }
.hamburger-btn { display:inline-block; background:rgba(59,130,246,0.15); border:1px solid #3b82f6; color:#60a5fa; padding:0.35rem 0.7rem; border-radius:8px; cursor:pointer; font-size:1.3rem; line-height:1; }
.userchip { display:flex; align-items:center; gap:8px; font-size:13px; color:#94a3b8; }
.userchip img { width:30px; height:30px; border-radius:50%; border:2px solid var(--gold); }
@media (max-width:1024px) { .userchip span { display:none; } }
.danger-btn { display:none; background:rgba(239,68,68,0.18); border:1px solid #ef4444; color:#fca5a5; padding:0.35rem 0.8rem; border-radius:8px; cursor:pointer; font-family:inherit; font-size:0.85rem; font-weight:bold; white-space:nowrap; animation:dgpulse 2s infinite; }
.danger-btn.show { display:inline-block; }
@keyframes dgpulse { 0%,100% { box-shadow:0 0 0 0 rgba(239,68,68,0.45); } 50% { box-shadow:0 0 0 7px rgba(239,68,68,0); } }
.logo.tg { cursor:pointer; user-select:none; -webkit-tap-highlight-color:transparent; }
.dov { display:none; position:fixed; inset:0; background:rgba(5,10,20,0.65); backdrop-filter:blur(2px); z-index:1400; }
.dov.open { display:block; }
.drawer { position:fixed; top:0; right:0; height:100%; width:270px; max-width:82vw; background:rgba(5,15,30,0.98); border-left:1px solid rgba(59,130,246,0.35); z-index:1500; transform:translateX(100%); transition:transform .25s ease; padding:14px 0; box-shadow:-8px 0 30px rgba(0,0,0,0.6); display:flex; flex-direction:column; }
.drawer.open { transform:none; }
.drawer .dh { padding:6px 20px 16px; border-bottom:1px solid rgba(59,130,246,0.2); margin-bottom:6px; }
.drawer button.item { display:block; width:100%; background:transparent; border:none; border-bottom:1px solid rgba(59,130,246,0.08); color:#94a3b8; padding:14px 22px; text-align:right; font-family:inherit; font-size:0.95rem; cursor:pointer; }
.drawer button.item:hover, .drawer button.item.on { background:rgba(59,130,246,0.18); color:#60a5fa; }
.wrap { max-width:1000px; margin:0 auto; padding:20px 14px 60px; }
.card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:18px; margin-bottom:16px; box-shadow:0 4px 20px rgba(0,0,0,0.4); }
h1,h2,h3 { color:var(--gold-soft); margin-bottom:12px; }
h2 { font-size:1.25rem; }
.btn { display:inline-block; background:linear-gradient(135deg,var(--green),var(--green2)); color:#fff; border:none; border-radius:8px; padding:0.6rem 1.3rem; font-size:0.9rem; font-weight:700; cursor:pointer; transition:.2s; font-family:inherit; text-decoration:none; }
.btn:hover { opacity:.85; transform:translateY(-1px); }
.btn:disabled { opacity:.5; cursor:wait; }
.btn.danger { background:#ef4444; }
.btn.ok { background:linear-gradient(135deg,#15803d,#22c55e); }
.btn.gray { background:rgba(255,255,255,0.08); border:1px solid rgba(59,130,246,0.25); color:#94a3b8; }
.btn.sm { padding:0.38rem 0.85rem; font-size:0.8rem; }
input, select { width:100%; padding:10px 12px; border-radius:8px; border:1px solid var(--border); background:rgba(255,255,255,0.06); color:#fff; font-size:14px; font-family:inherit; }
select option { background:#0d1f3c; }
input:focus, select:focus { outline:none; border-color:var(--gold-soft); }
.row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; justify-content:space-between; }
.badge { display:inline-block; padding:3px 10px; border-radius:20px; font-size:12px; font-weight:bold; white-space:nowrap; }
.badge.high { background:rgba(239,68,68,0.15); color:#fca5a5; border:1px solid #ef4444; }
.badge.medium { background:rgba(234,179,8,0.15); color:#fbbf24; border:1px solid #eab308; }
.badge.low { background:rgba(59,130,246,0.15); color:#93c5fd; border:1px solid #3b82f6; }
.badge.done { background:rgba(34,197,94,0.15); color:#4ade80; border:1px solid #22c55e; }
.filters { display:grid; grid-template-columns:1fr 1fr auto; gap:10px; align-items:center; }
@media (max-width:640px) { .filters { grid-template-columns:1fr; } }
.chk { display:flex; align-items:center; gap:8px; font-size:13px; color:#94a3b8; cursor:pointer; white-space:nowrap; }
.chk input { width:auto; }
.tfbar:empty { display:none; }
.tfbar { margin:10px 0 2px; }
.tfpill { display:inline-flex; align-items:center; gap:10px; background:rgba(59,130,246,0.15); border:1px solid #3b82f6; color:#bfdbfe; border-radius:999px; padding:5px 8px 5px 14px; font-size:13px; font-weight:700; max-width:100%; }
.tfpill span { overflow-wrap:anywhere; }
.tfpill button { background:rgba(255,255,255,0.12); border:none; color:#fff; width:24px; height:24px; border-radius:50%; cursor:pointer; font-size:13px; line-height:1; flex:none; }
.tfpill button:hover { background:#ef4444; }
.tfchips { display:flex; flex-wrap:wrap; gap:8px; margin:8px 0 14px; }
.tftabs { display:flex; gap:8px; margin:6px 0 12px; }
.tftabs .btn { flex:1; text-align:center; }
.bn-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(320px,1fr)); gap:12px; }
.bn-grid .card { margin-bottom:0; }
.bn-card { cursor:pointer; display:flex; gap:12px; align-items:flex-start; transition:.15s; }
.bn-card:hover { border-color:var(--gold-soft); transform:translateY(-1px); }
.bn-card img { width:56px; height:56px; border-radius:50%; object-fit:cover; flex:none; border:2px solid #ef4444; background:#0b1730; }
.bn-rs { color:#cbd5e1; font-size:13px; line-height:1.6; margin:2px 0 4px; display:-webkit-box; -webkit-line-clamp:2; -webkit-box-orient:vertical; overflow:hidden; overflow-wrap:anywhere; }
.bn-hero { display:flex; gap:14px; align-items:center; margin-bottom:10px; }
.bn-hero img { width:84px; height:84px; border-radius:50%; object-fit:cover; border:3px solid #ef4444; background:#0b1730; flex:none; }
.bn-row { display:flex; justify-content:space-between; align-items:flex-start; gap:12px; padding:9px 0; border-bottom:1px dashed rgba(255,255,255,0.09); font-size:13px; }
.bn-row > span { color:var(--muted); flex:none; }
.bn-row > b { text-align:left; overflow-wrap:anywhere; font-weight:700; }
.bn-who { display:inline-flex; align-items:center; gap:7px; }
.bn-who img { width:26px; height:26px; border-radius:50%; object-fit:cover; }
.bn-reason { background:rgba(255,255,255,0.05); border:1px solid var(--border); border-radius:10px; padding:10px 12px; margin:8px 0; line-height:1.8; white-space:pre-wrap; overflow-wrap:anywhere; font-size:13px; }
.tfgrid { display:grid; grid-template-columns:1fr 1fr; gap:8px 10px; align-items:center; }
.tfgrid .tfl { grid-column:1 / -1; font-size:12px; color:#94a3b8; margin-top:6px; }
.tfpr { display:flex; flex-wrap:wrap; gap:8px; margin-top:8px; }
.log-item { background:rgba(255,255,255,0.02); border:1px solid rgba(59,130,246,0.2); border-radius:10px; padding:12px 15px; margin-bottom:9px; display:flex; justify-content:space-between; align-items:flex-start; gap:12px; font-size:0.88rem; flex-wrap:wrap; }
.log-item.sus { border-color:rgba(239,68,68,0.55); background:rgba(239,68,68,0.06); }
.log-item.sus.medium { border-color:rgba(234,179,8,0.55); background:rgba(234,179,8,0.05); }
.log-item.fin { opacity:.6; }
.log-item.watchev { border-color:#ef4444; border-right:4px solid #ef4444; background:rgba(239,68,68,0.11); }
.wbar { display:flex; gap:6px; align-items:center; flex-shrink:0; }
.wbtn { background:rgba(239,68,68,0.15); border:1px solid #ef4444; color:#fecaca; padding:0.3rem 0.65rem; border-radius:8px; cursor:pointer; font-family:inherit; font-size:0.8rem; font-weight:bold; white-space:nowrap; }
.wbtn.inv { background:rgba(59,130,246,0.15); border-color:#3b82f6; color:#bfdbfe; }
.wbtn .s { display:none; }
@media (max-width:900px) { .wbtn .l { display:none; } .wbtn .s { display:inline; } .wbtn { padding:0.3rem 0.5rem; font-size:0.75rem; } }
.log-body { flex:1; min-width:210px; }
.log-title { font-weight:800; margin-bottom:4px; display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
.log-det { color:#cbd5e1; white-space:pre-line; line-height:1.8; font-size:13px; word-break:break-word; }
.log-meta { color:var(--muted); font-size:12px; margin-top:6px; }
.log-act { display:flex; gap:6px; flex-wrap:wrap; }
.grid3 { display:grid; grid-template-columns:repeat(3,1fr); gap:10px; margin-bottom:16px; }
.grid4 { display:grid; grid-template-columns:repeat(4,1fr); gap:10px; margin-bottom:16px; }
@media (max-width:640px) { .grid3, .grid4 { grid-template-columns:repeat(2,1fr); } }
.stat { text-align:center; padding:14px; background:rgba(255,255,255,0.03); border-radius:10px; border:1px solid var(--border); }
.stat .num { font-size:26px; font-weight:900; color:var(--gold-soft); }
.stat .lbl { font-size:12px; color:var(--muted); }
.stat.red .num { color:#f87171; } .stat.green .num { color:#4ade80; } .stat.amber .num { color:#fbbf24; }
.bars { display:flex; align-items:flex-end; gap:8px; height:150px; padding-top:10px; }
.bar { flex:1; display:flex; flex-direction:column; align-items:center; justify-content:flex-end; height:100%; font-size:11px; color:var(--muted); gap:4px; }
.bar i { display:block; width:100%; border-radius:6px 6px 0 0; background:linear-gradient(180deg,#60a5fa,#1d4ed8); min-height:3px; }
.bar b { color:var(--gold-soft); font-size:12px; }
.bar { cursor:pointer; } .bar:hover i { filter:brightness(1.3); } .stat.click { cursor:pointer; transition:.15s; } .stat.click:hover { border-color:var(--gold); transform:translateY(-2px); }
.tabs { display:flex; gap:8px; margin-bottom:14px; flex-wrap:wrap; }
.tab { background:rgba(255,255,255,0.04); border:1px solid rgba(59,130,246,0.3); padding:9px 18px; border-radius:8px; cursor:pointer; font-size:13px; color:#94a3b8; font-family:inherit; }
.tab.active { background:var(--green2); color:#fff; border-color:var(--green2); }
.chip { display:inline-block; padding:2px 9px; border-radius:20px; font-size:11px; font-weight:bold; margin:2px 0 2px 4px; }
.chip.critical { background:rgba(239,68,68,0.18); color:#fca5a5; border:1px solid #ef4444; }
.chip.high { background:rgba(234,179,8,0.15); color:#fbbf24; border:1px solid #eab308; }
.en { color:#94a3b8; font-weight:400; font-size:0.85em; margin-inline-start:4px; direction:ltr; unicode-bidi:isolate; display:inline-block; }
.mlist { display:flex; align-items:center; gap:10px; padding:8px 4px; border-bottom:1px dashed rgba(255,255,255,0.07); }
.mlist img { width:36px; height:36px; border-radius:50%; flex:none; }
.chip.safe { background:rgba(59,130,246,0.12); color:#93c5fd; border:1px solid rgba(59,130,246,0.4); }
.dot { display:inline-block; width:11px; height:11px; border-radius:50%; margin-inline-end:6px; vertical-align:middle; }
.st { display:inline-block; width:10px; height:10px; border-radius:50%; margin-inline-end:6px; }
.st.online { background:#22c55e; } .st.idle { background:#eab308; } .st.dnd { background:#ef4444; } .st.offline, .st.unknown { background:#64748b; }
.bot { display:flex; gap:12px; align-items:flex-start; flex-wrap:wrap; }
.bot img { width:52px; height:52px; border-radius:50%; border:2px solid var(--gold); }
.ov.blur { background:rgba(3,10,24,.55); backdrop-filter:blur(12px); -webkit-backdrop-filter:blur(12px); overscroll-behavior:contain; }
.cw-steps { display:flex; gap:5px; margin:10px 0 16px; } .cw-steps i { flex:1; height:4px; border-radius:4px; background:rgba(255,255,255,.12); } .cw-steps i.on { background:var(--gold); }
.cw-pick { display:grid; grid-template-columns:1fr 1fr; gap:10px; }
.cw-card { padding:22px 10px; border-radius:14px; border:2px solid rgba(255,255,255,.14); background:none; color:inherit; font:inherit; cursor:pointer; font-size:17px; }
.cw-card.on, .cw-item.on { border-color:var(--gold); background:rgba(212,175,55,.13); }
.cw-list { max-height:48vh; overflow-y:auto; overscroll-behavior:contain; }
.cw-item { display:flex; align-items:center; gap:10px; padding:11px 12px; margin-bottom:6px; border-radius:10px; border:1px solid rgba(255,255,255,.14); cursor:pointer; }
.cw-item input { width:18px; height:18px; margin:0; flex:none; }
.ov { position:fixed; inset:0; background:rgba(0,0,0,0.72); z-index:4000; display:flex; align-items:flex-start; justify-content:center; overflow-y:auto; padding:20px 12px; }
.modal { background:#0d1f3c; border:1px solid var(--gold); border-radius:14px; padding:20px; max-width:560px; width:100%; margin:auto; }
.modal h3 { text-align:center; }
.prow { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:8px 4px; border-bottom:1px dashed rgba(255,255,255,0.07); font-size:13px; }
.prow.crit { background:rgba(239,68,68,0.07); } .prow.hi { background:rgba(234,179,8,0.05); }
.sw { position:relative; width:44px; height:24px; flex-shrink:0; }
.sw input { opacity:0; width:0; height:0; }
.sw span { position:absolute; inset:0; background:#334155; border-radius:24px; transition:.2s; cursor:pointer; }
.sw span:before { content:''; position:absolute; height:18px; width:18px; right:3px; top:3px; background:#fff; border-radius:50%; transition:.2s; }
.sw input:checked + span { background:var(--green2); }
.sw input:checked + span:before { transform:translateX(-20px); }
.tri { display:flex; gap:4px; }
.tri button { border:1px solid var(--border); background:rgba(255,255,255,0.05); color:#94a3b8; border-radius:6px; width:34px; height:28px; cursor:pointer; font-size:14px; font-family:inherit; }
.tri button.a.on { background:#16a34a; color:#fff; border-color:#22c55e; }
.tri button.n.on { background:#475569; color:#fff; }
.tri button.d.on { background:#dc2626; color:#fff; border-color:#ef4444; }
.msg { border-bottom:1px solid var(--border); padding:8px 2px; font-size:13px; line-height:1.7; }
.msg b { color:var(--gold-soft); }
.imgrow { display:flex; flex-wrap:wrap; gap:8px; margin-top:8px; }
.imgrow img { width:110px; height:110px; object-fit:cover; border-radius:8px; border:1px solid var(--border); cursor:pointer; }
.log-item[data-id] { cursor:pointer; transition:border-color .15s; touch-action:pan-y; }
.log-item[data-id]:hover { border-color:rgba(96,165,250,0.75); }
.livedot { display:inline-block; width:10px; height:10px; border-radius:50%; background:#ef4444; margin-left:8px; animation:livep 1.2s infinite; }
@keyframes livep { 0%{opacity:1;transform:scale(1)} 50%{opacity:.35;transform:scale(1.35)} 100%{opacity:1;transform:scale(1)} }
.lvp { display:flex; align-items:center; gap:8px; padding:7px 10px; border-radius:8px; background:rgba(255,255,255,0.03); margin:4px 0; font-size:13px; }
.lvp.sp { background:rgba(74,222,128,0.14); outline:1px solid rgba(74,222,128,0.55); }
.lvp img { width:26px; height:26px; border-radius:50%; }
.btn.rec-wide { display:block; width:100%; box-sizing:border-box; text-align:center; background:linear-gradient(135deg,#1d4ed8,#2563eb 55%,#3b82f6); color:#fff; font-size:1.05rem; padding:0.85rem 1rem; border-radius:12px; margin-top:8px; box-shadow:0 4px 14px rgba(37,99,235,.45); }
/* ══ التسجيلات المباشرة (غرفة الاستماع) ══ */
.lvroom { position:fixed; inset:0; z-index:3900; background:#050d1a; display:flex; flex-direction:column; direction:rtl; padding-top:env(safe-area-inset-top,0px); }
.rm-top { padding:14px 16px 6px; }
.rm-title { font-size:1.25rem; font-weight:800; color:#60a5fa; }
.rm-live { font-size:12px; color:#94a3b8; margin-top:4px; display:flex; align-items:center; }
.rm-body { flex:1; overflow-y:auto; padding:12px 14px; -webkit-overflow-scrolling:touch; }
.rm-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(150px,1fr)); gap:12px; }
.rm-card { background:#0f1a2c; border:1px solid rgba(59,130,246,.18); border-radius:16px; padding:16px 10px; text-align:center; transition:.2s; }
.rm-card.sp { border-color:#3b82f6; box-shadow:0 0 0 2px rgba(59,130,246,.7), 0 0 18px rgba(59,130,246,.35); }
.rm-card.sp .rm-av { box-shadow:0 0 0 3px #3b82f6; }
.rm-av { width:64px; height:64px; border-radius:50%; margin:0 auto 10px; display:flex; align-items:center; justify-content:center; font-size:26px; font-weight:800; color:#fff; background:linear-gradient(135deg,#1d4ed8,#3b82f6); object-fit:cover; }
.rm-name { font-weight:700; font-size:14px; color:#e2e8f0; margin-bottom:8px; word-break:break-word; }
.rm-mic { display:inline-block; padding:4px 12px; border-radius:20px; font-size:12px; font-weight:700; }
.rm-mic.off { color:#f87171; border:1px solid rgba(239,68,68,.55); background:rgba(239,68,68,.1); }
.rm-mic.on { color:#93c5fd; border:1px solid rgba(59,130,246,.7); background:rgba(59,130,246,.18); }
.rm-foot { border-top:1px solid rgba(59,130,246,.3); padding:8px 12px calc(12px + env(safe-area-inset-bottom,0px)); background:#050d1a; }
.rm-lvl { height:4px; background:rgba(255,255,255,.08); border-radius:4px; overflow:hidden; margin-bottom:6px; }
#tk-lvl { height:100%; width:0; background:#22c55e; transition:width .08s; }
.rm-st { text-align:center; color:#94a3b8; font-size:12px; min-height:18px; margin-bottom:8px; line-height:1.6; }
.rm-bar { display:flex; gap:10px; justify-content:center; flex-wrap:wrap; }
.rm-b { border:1px solid rgba(59,130,246,.3); background:#111c2e; color:#e2e8f0; padding:13px 24px; border-radius:999px; font-family:inherit; font-weight:800; font-size:.95rem; cursor:pointer; }
.rm-b.blue { background:linear-gradient(135deg,#1d4ed8,#3b82f6); border-color:#3b82f6; color:#fff; }
.rm-b.danger { background:#ef4444; border-color:#ef4444; color:#fff; }
#tk-btn.danger { background:#16a34a; border-color:#16a34a; }
.rm-b.gray { opacity:.6; }
.rm-b:disabled { cursor:wait; }
.rm-card { cursor:pointer; }
.rm-card.out { opacity:.4; }
.rm-card.pick:not(.sp) { border-color:#22c55e; box-shadow:0 0 0 2px rgba(34,197,94,.55); }
.rm-pk { display:none; font-size:11px; color:#4ade80; margin-top:6px; font-weight:700; }
.rm-card.pick .rm-pk { display:block; }
.rm-mic.open { color:#86efac; border:1px solid rgba(34,197,94,.6); background:rgba(34,197,94,.12); }
.rm-mic.unk { color:#94a3b8; border:1px solid rgba(148,163,184,.4); background:rgba(148,163,184,.08); }
.rm-mic.out { color:#94a3b8; border:1px solid rgba(148,163,184,.4); background:rgba(148,163,184,.08); }
.rm-clock { font-size:30px; font-weight:800; color:#e2e8f0; text-align:center; direction:ltr; margin-top:6px; }
.rm-seek { width:100%; direction:ltr; margin:4px 0 8px; }
.card.clk { cursor:pointer; }
.card.clk:hover { border-color:rgba(248,113,113,0.7); }
#toast { position:fixed; bottom:20px; left:50%; transform:translateX(-50%); background:#0d1f3c; padding:10px 20px; border-radius:10px; border:1px solid var(--gold); z-index:6000; display:none; max-width:90vw; text-align:center; }
.center { text-align:center; } .muted { color:var(--muted); }
.warn { background:rgba(234,179,8,0.1); border:1px solid #eab308; color:#fde68a; border-radius:10px; padding:10px 14px; font-size:13px; margin-bottom:14px; }
.auth-page { min-height:100vh; display:flex; align-items:center; justify-content:center; padding:24px 14px; }
.auth-card { width:100%; max-width:480px; background:linear-gradient(180deg,#0d1f3c,#0a1628); border:1px solid var(--border); border-radius:24px; padding:36px 32px; box-shadow:0 25px 60px rgba(0,0,0,0.55); text-align:center; }
.auth-card .ico { font-size:64px; margin-bottom:8px; }
.auth-card h1 { font-size:1.9rem; color:#3b82f6; text-shadow:0 0 20px rgba(59,130,246,0.5); margin-bottom:6px; }
.auth-card p { color:#94a3b8; line-height:1.9; margin-bottom:22px; }
.auth-card .btn { width:100%; padding:15px; font-size:1.05rem; border-radius:999px; }
.auth-card.deny { border-color:rgba(239,68,68,0.5); } .auth-card.deny h1 { color:#f87171; text-shadow:none; }

/* ══ إصلاحات الجوال والايباد ══ */
html { -webkit-text-size-adjust:100%; overflow-x:hidden; max-width:100%; }
body { overflow-x:hidden; max-width:100vw; min-height:100dvh; }
nav { height:auto; min-height:62px; padding-top:env(safe-area-inset-top,0px); }
.nav-start { min-width:0; flex:1; }
.logo { overflow:hidden; text-overflow:ellipsis; min-width:0; }
.userchip { flex-shrink:0; }
.wrap, .card, .log-body, .log-det, .log-meta, .prow span, .log-title { min-width:0; }
.wrap { width:100%; }
.log-det, .log-meta, .log-title, .msg, .prow span { overflow-wrap:anywhere; word-break:break-word; }
.filters > * { min-width:0; }
.drawer { visibility:hidden; pointer-events:none; padding-top:calc(14px + env(safe-area-inset-top,0px)); }
.drawer.open { visibility:visible; pointer-events:auto; }
.ov { padding:calc(14px + env(safe-area-inset-top,0px)) 10px 20px; }
@media (max-width:640px) {
  .hide-sm { display:none; }
  .logo { font-size:1.05rem; }
  nav { padding-left:.7rem; padding-right:.7rem; }
  .wrap { padding:14px 10px 50px; }
  .card { padding:14px; border-radius:12px; }
  h2 { font-size:1.1rem; }
  .log-item { padding:11px 12px; }
  .log-body { min-width:0; flex:1 1 100%; }
  .log-act { width:100%; }
  .log-act .btn { flex:1 1 auto; text-align:center; }
  .modal { padding:16px; }
  .tabs .tab { flex:1 1 auto; text-align:center; padding:9px 10px; }
  .bot { flex-direction:row; }
  .bot > div { min-width:0; flex:1 1 60%; }
  .bot > .btn { width:100%; }
  .stat .num { font-size:22px; }
  .auth-card { padding:28px 20px; border-radius:20px; }
}
/* ══ نوافذ ما تتحرك ══ */
.ov { overscroll-behavior:contain; -webkit-overflow-scrolling:touch; }
.modal { margin:0 auto; }
.nov { position:fixed; inset:0; z-index:6000; background:rgba(2,6,15,0.85); backdrop-filter:blur(3px); display:flex; align-items:flex-start; justify-content:center; overflow-y:auto; padding:calc(20px + env(safe-area-inset-top,0px)) 14px 24px; }
.nbox { background:#0d1f3c; border:2px solid #ef4444; border-radius:16px; padding:22px; max-width:520px; width:100%; margin:auto; animation:npulse 1.6s ease-in-out infinite; }
.nbox.info { border-color:#3b82f6; animation:none; box-shadow:0 0 30px rgba(59,130,246,.3); }
.nbox h3 { color:#f87171; margin-bottom:12px; font-size:1.1rem; }
.nbox.info h3 { color:#60a5fa; }
.nbox.warn { border-color:#f59e0b; animation:none; box-shadow:0 0 34px rgba(245,158,11,.4); }
.nbox.warn h3 { color:#fbbf24; }
#tbar { position:sticky; top:0; z-index:950; background:linear-gradient(180deg,#1b2a4a,#12203a); border-bottom:2px solid #f59e0b; padding:calc(6px + env(safe-area-inset-top,0px)) 10px 6px; box-shadow:0 4px 18px rgba(0,0,0,.5); }
#tbar .trow { display:flex; align-items:center; gap:8px; flex-wrap:wrap; padding:4px 0; }
#tbar .trow + .trow { border-top:1px solid rgba(255,255,255,.08); }
#tbar .ttxt { flex:1; min-width:140px; cursor:pointer; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; font-size:13px; }
#tbar .ttxt.open { white-space:normal; }
.ttim { font-variant-numeric:tabular-nums; font-weight:700; color:#fbbf24; white-space:nowrap; }
.pov { position:fixed; inset:0; z-index:5500; background:rgba(0,0,0,.62); display:flex; align-items:center; justify-content:center; padding:16px; }
.pbox { background:#0d1f3c; border:1px solid rgba(59,130,246,.45); border-radius:14px; padding:16px; width:100%; max-width:380px; max-height:80vh; overflow-y:auto; }
.pbox h3 { margin-bottom:10px; color:#60a5fa; }
.pit { display:block; width:100%; text-align:right; background:rgba(255,255,255,.05); border:1px solid transparent; border-radius:10px; color:#e2e8f0; padding:11px 12px; margin-bottom:6px; font:inherit; cursor:pointer; }
.pit.on { border-color:#3b82f6; background:rgba(59,130,246,.18); }
.selbtn { display:inline-block; min-width:80px; background:rgba(255,255,255,.06); border:1px solid rgba(59,130,246,.35); border-radius:10px; color:#e2e8f0; padding:9px 12px; font:inherit; cursor:pointer; text-align:right; }
.pcal { display:grid; grid-template-columns:repeat(7,1fr); gap:4px; margin:8px 0; text-align:center; }
.pcal .pd { padding:9px 0; border-radius:8px; background:rgba(255,255,255,.05); border:1px solid transparent; color:#e2e8f0; font:inherit; cursor:pointer; }
.pcal .pd.on { background:#3b82f6; }
.pcal .pd.td { border-color:#f59e0b; }
.pcal .ph { color:#60a5fa; font-size:12px; padding:4px 0; }
.segb { display:flex; gap:8px; margin:10px 0; }
.segb .btn { flex:1; }
.chips { display:flex; gap:6px; flex-wrap:wrap; margin:6px 0; }
.nbox .nq { background:rgba(255,255,255,.05); border-radius:10px; padding:10px 12px; margin:10px 0; line-height:1.9; white-space:pre-wrap; word-break:break-word; }
.nbox .nfrom { display:flex; align-items:center; gap:10px; margin-bottom:8px; }
.nbox .nfrom img { width:38px; height:38px; border-radius:50%; border:2px solid var(--gold); }
@keyframes npulse { 0%,100% { box-shadow:0 0 22px rgba(239,68,68,.25); } 50% { box-shadow:0 0 48px rgba(239,68,68,.6); } }
/* ══ التسجيل التوضيحي للروم الصوتي ══ */
.rp-clock { font-size:26px; font-weight:800; text-align:center; color:var(--gold-soft); direction:ltr; }
.rp-prog { height:6px; background:rgba(255,255,255,0.08); border-radius:4px; overflow:hidden; margin:8px 0 12px; }
.rp-prog div { height:100%; width:0; background:var(--green2); }
.rp-row { display:flex; justify-content:space-between; align-items:center; gap:8px; padding:7px 10px; margin-bottom:6px; border-radius:10px; border:1px solid var(--border); background:rgba(255,255,255,0.04); font-size:13px; transition:background .2s, opacity .2s; }
.rp-row.wait { opacity:.4; }
.rp-row.in { background:rgba(34,197,94,0.16); border-color:#22c55e; }
.rp-row.out { background:rgba(100,116,139,0.18); opacity:.75; }
.rp-row.talk { box-shadow:0 0 0 2px #22c55e; }
.rp-mic { font-size:11px; font-weight:700; color:#94a3b8; margin-right:4px; }
.rp-mic.live { color:#4ade80; animation:rpPulse .9s ease-in-out infinite; }
@keyframes rpPulse { 0%,100% { opacity:1; } 50% { opacity:.45; } }
.rp-feed { max-height:120px; overflow-y:auto; font-size:12px; color:#cbd5e1; margin-top:8px; line-height:1.9; }
.vr-lane { margin-bottom:8px; }
.vr-lh { direction:rtl; font-size:12px; display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:3px; }
.vr-bar { position:relative; height:18px; background:rgba(255,255,255,0.05); border-radius:5px; overflow:hidden; cursor:pointer; }
.vr-pres { position:absolute; top:0; bottom:0; background:rgba(148,163,184,0.22); }
.vr-sp { position:absolute; top:3px; bottom:3px; border-radius:3px; }
`;

const HEAD = (title) => `<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>${title}</title>
<link href="https://fonts.googleapis.com/css2?family=Tajawal:wght@400;500;700;800&display=swap" rel="stylesheet">
<style>${CSS}</style></head>`;

function loginHint(c) {
    if (c === "state") return "انتهت صلاحية محاولة الدخول — افتح الموقع من جديد واضغط تسجيل الدخول مرة وحدة.";
    if (/invalid_client|_401/.test(c)) return "الـ Client Secret أو الـ Client ID غلط في إعدادات الاستضافة.";
    if (/invalid_grant/.test(c)) return "رابط الرجوع (Redirect URI) ما يطابق اللي في ديسكورد، أو الكود انستخدم قبل — جرّب مرة ثانية.";
    if (/_429_cf|_403|_1015/.test(c)) return "ديسكورد (Cloudflare) حاجب عنوان الاستضافة مؤقتاً — لا تكرر الضغط، انتظر 15–30 دقيقة ثم جرّب مرة وحدة.";
    const m = /_429_r(\d+)/.exec(c);
    if (m) return "ديسكورد حاط حد طلبات مؤقت — جرّب بعد " + m[1] + " ثانية (لا تكرر الضغط).";
    if (/_429/.test(c)) return "ديسكورد حاجب الطلبات مؤقتاً (ضغط على عنوان الاستضافة) — جرّب بعد دقيقة.";
    if (/network/.test(c)) return "السيرفر ما قدر يوصل لديسكورد — جرّب بعد شوي.";
    if (/^discord_access_denied/.test(c)) return "أنت رفضت صلاحية الدخول في ديسكورد.";
    return "";
}
function loginPage(mode, detail) {
    let body;
    if (mode === "denied") body = `<div class="auth-card deny"><div class="ico">⛔</div><h1>غير مصرّح</h1>
        <p>هذا الموقع فقط لمنسوبي الأمن السيبراني.<br>حسابك لا يملك الرتبة المطلوبة.</p>
        <a class="btn gray" href="/auth/discord">تسجيل الدخول بحساب آخر</a></div>`;
    else body = `<div class="auth-card"><div class="ico">🛡️</div><h1>${CONFIG.SITE_NAME}</h1>
        <p>${CONFIG.SITE_SUB}<br>الدخول مخصّص لمنسوبي الأمن السيبراني فقط، سجّل دخولك بحساب ديسكورد ليتم التحقق من رتبتك.</p>
        ${mode === "err" ? '<div class="warn">صار خطأ أثناء تسجيل الدخول، حاول مرة ثانية.' + (/^[A-Za-z0-9_\-]{1,60}$/.test(detail || "") && detail !== "1" ? ((loginHint(detail) ? "<br>" + loginHint(detail) : "") + '<br><small dir="ltr" style="opacity:.7">code: ' + detail + "</small>") : "") + "</div>" : ""}
        <a class="btn" href="/auth/discord">🔐 تسجيل الدخول عبر ديسكورد</a></div>`;
    return HEAD(CONFIG.SITE_NAME) + `<body><div class="auth-page">${body}</div></body></html>`;
}

const CLIENT = String.raw`
var PAGES=[['logs','📜 اللوق'],['stats','📊 الإحصائيات'],['bots','🤖 البوتات'],['perms','🔐 صلاحيات السيرفر'],['bans','🔨 الباندات']];
var S={page:'logs',q:'',cat:'',unres:false,cu:false,events:[],sig:'',timer:null,permsTab:'roles',permsView:'danger',permsQ:'',meta:null,presence:true,level:'view',meId:null,tf:null};
var CATS=[['','الكل'],['sus','⚠️ العمليات المشبوهة'],['watch','🔴 تحت المراقبة'],['newacc','🆕 حسابات جديدة'],['join','دخول'],['leave','خروج'],['kick','طرد'],['ban','حظر'],['role','الرتب'],['inquiry','📩 استفسارات الرتب'],['channel','القنوات'],['voice','🎙️ الرومات الصوتية'],['message','الرسائل المحذوفة'],['probot','🧹 حذف عبر ProBot'],['bot','البوتات'],['webhook','ويبهوكس'],['everyone','منشن everyone'],['server','إعدادات السيرفر'],['panel','عمليات اللوحة']];
var RULE_AR={profanity:'سب / ألفاظ نابية',danger_manual:'خطر',new_account:'حساب جديد',mass_roles_created:'رتب جماعية',mass_role_delete:'حذف رتب',mass_channel_create:'إنشاء قنوات',mass_channel_delete:'حذف قنوات',mass_ban:'حظر جماعي',mass_kick:'طرد جماعي',dangerous_perm_grant:'صلاحيات خطيرة',dangerous_role_assigned:'رتبة خطيرة',bot_added:'بوت جديد',webhook_created:'ويبهوك',everyone_spam:'منشن everyone',mass_join:'غارة دخول',mass_msg_delete:'مسح ضخم',server_changed:'إعدادات السيرفر'};
function $(id){return document.getElementById(id);}
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function toast(m){var t=$('toast');t.textContent=m;t.style.display='block';clearTimeout(t._t);t._t=setTimeout(function(){t.style.display='none';},3200);}
function fmt(d){try{return new Date(d).toLocaleString('ar-SA',{timeZone:'Asia/Riyadh',hour12:true,dateStyle:'medium',timeStyle:'short'});}catch(e){return new Date(d).toLocaleString();}}
function ago(d){var s=Math.floor((Date.now()-new Date(d).getTime())/1000);if(s<60)return 'الحين';if(s<3600)return 'قبل '+Math.floor(s/60)+' دقيقة';if(s<86400)return 'قبل '+Math.floor(s/3600)+' ساعة';return 'قبل '+Math.floor(s/86400)+' يوم';}
/* ══ تسجيل الروم الصوتي: شريط صوت + مسارات كل شخص + اختيار مقطع ══ */
var VR=null;
var VR_COL=['#38bdf8','#4ade80','#f472b6','#fbbf24','#a78bfa','#fb923c','#2dd4bf','#f87171','#a3e635','#e879f9'];
function vrT(ms){try{return new Date(ms).toLocaleTimeString('ar-SA-u-nu-latn',{timeZone:'Asia/Riyadh',hour12:true,hour:'numeric',minute:'2-digit',second:'2-digit'});}catch(e){return new Date(ms).toLocaleTimeString();}}
function vrDur(ms){var s=Math.max(0,Math.round(ms/1000)),h=Math.floor(s/3600),m=Math.floor((s%3600)/60),x=s%60;return h?h+' س '+m+' د':(m?m+' د '+x+' ث':x+' ث');}
function vrMS(ms){var s=Math.max(0,Math.floor(ms/1000)),h=Math.floor(s/3600),m=Math.floor((s%3600)/60),x=s%60;return (h?h+':'+(m<10?'0':'')+m:m)+':'+(x<10?'0':'')+x;}
function vrParse(t){t=String(t||'').trim();if(!t)return null;var p=t.split(':'),n=0;for(var i=0;i<p.length;i++){var v=parseFloat(p[i]);if(isNaN(v))return null;n=n*60+v;}return Math.round(n*1000);}
function vrStop(){
  if(VR){
    if(VR.timer)clearInterval(VR.timer);
    for(var k in VR.els){try{VR.els[k].pause();VR.els[k].removeAttribute('src');}catch(e){}}
  }
  VR=null;
}
function vrClose(){vrStop();closeModal();}
function vrDiag(s){
  var sup='';try{sup=new Audio().canPlayType('audio/ogg; codecs=opus');}catch(e){}
  var starts=(s.speech||[]).filter(function(e){return e[1]===1;}).length;
  var w='';
  if(!sup)w='⚠️ متصفحك ما يشغّل صيغة Ogg Opus، جرّب Chrome أو حدّث النظام.';
  else if(!s.pkts&&starts)w='⚠️ البوت شاف إنك تتكلم لكن ما وصله أي صوت.';
  else if(!s.pkts)w='⚠️ ما وصل أي صوت للبوت في هذي الجلسة.';
  if(s.decErr)w+=' خطأ: '+esc(s.decErr);
  if(!w)return '';
  var det='';
  if(!s.pkts&&(s.dbg||s.dep))det='<details style="margin:6px 0"><summary class="muted" style="font-size:12px">تفاصيل فنية</summary><pre style="direction:ltr;text-align:left;font-size:10px;white-space:pre-wrap;max-height:160px;overflow:auto">'+esc((s.dep||'')+'\n'+(s.dbg||''))+'</pre></details>';
  return '<p style="font-size:12px;color:#fbbf24;line-height:1.8">'+w+'</p>'+det;
}
async function vrOpen(sid,at){
  vrStop();
  modal('<h3>🎬 تسجيل توضيحي</h3><p class="muted center" style="padding:20px 0">جارِ التحميل...</p>');
  var j;
  try{j=await api('/api/voice/'+encodeURIComponent(sid));}
  catch(e){closeModal();toast(e.message);return;}
  var s=j.session;
  s.tracks=s.tracks||{};
  var E=s.endedAt||s.lastAt||Date.now();
  var span=Math.max(1000,E-s.startedAt);
  var att=[],seen={};
  s.stays.forEach(function(st){
    if(!seen[st.uid]){seen[st.uid]={uid:st.uid,name:st.name,col:VR_COL[att.length%VR_COL.length],stays:[]};att.push(seen[st.uid]);}
    seen[st.uid].stays.push(st);
  });
  var ev={};
  s.speech.forEach(function(e){(ev[e[0]]=ev[e[0]]||[]).push([Number(e[2]),e[1]]);});
  var iv={};
  Object.keys(ev).forEach(function(u){
    var arr=ev[u].sort(function(a,b){return a[0]-b[0];}),cur=null;iv[u]=[];
    arr.forEach(function(x){if(x[1]===1){if(cur===null)cur=x[0];}else if(cur!==null){iv[u].push([cur,Math.max(cur+200,x[0])]);cur=null;}});
    if(cur!==null)iv[u].push([cur,Math.min(span,cur+1500)]);
  });
  VR={s:s,E:E,span:span,att:att,iv:iv,T:0,playing:false,rate:1,sel:{},els:{},r0:null,r1:null,clip:false,drag:false,last:Date.now(),timer:null,sid:sid,wait:0};
  if(at&&Number(at)>0){var _a=Number(at)-s.startedAt,_w=5*60*1000;VR.r0=Math.max(0,_a-_w);VR.r1=Math.min(span,_a+_w);VR.autoClip=true;VR.hit=_a;}   // مقطع السب: 5 دقايق قبل + 5 بعد
  VR.mv={};
  (s.mutes||[]).forEach(function(e){(VR.mv[e[0]]=VR.mv[e[0]]||[]).push([Number(e[2]),e[1]]);});
  Object.keys(VR.mv).forEach(function(u){VR.mv[u].sort(function(a,b){return a[0]-b[0];});});
  var hasTracks=Object.keys(s.tracks).length>0;
  var h='<h3>🎬 تسجيل توضيحي — '+esc(s.chName||'الروم المسجّل')+'</h3>'
    +'<div style="text-align:center;margin:14px 0"><div style="font-size:46px">'+(s.hasAudio?'🎧':'🎬')+'</div>'
    +'<p class="muted" style="font-size:13px;line-height:1.9;margin:8px 0 0">'+(s.hasAudio?'شريط صوت تتحكم فيه (تقدّم وتأخّر)، ومسار لكل شخص يبيّن متى تكلم، وتقدر تسمع شخص معيّن أو تحدد مقطع وتعرف مين تكلم فيه.'+(hasTracks?'':' (هذي جلسة قديمة: بدون صوت منفصل لكل شخص)'):'هذي الجلسة بدون صوت، تقدر تشوف مين تكلم ومتى.')+'</p></div>'
    +'<div class="card" style="margin:8px 0;padding:6px 12px">'
    +'<div class="prow"><span class="muted">📅 بدأت</span><b>'+esc(fmt(s.startedAt))+'</b></div>'
    +'<div class="prow"><span class="muted">⏱️ المدة</span><b>'+esc(vrDur(span))+(s.live?' (جارية الحين)':'')+'</b></div>'
    +'<div class="prow" style="border:none"><span class="muted">👥 عدد الحضور</span><b>'+att.length+'</b></div></div>'
    +vrDiag(s)
    +'<div class="row" style="justify-content:center;gap:8px"><button class="btn" onclick="vrRoomOpen()">🖥️ تحويل للنافذة الجديدة</button><button class="btn" onclick="vrStart()">▶️ فتح المشغّل</button><button class="btn gray sm" onclick="vrClose()">✖ إغلاق</button></div>';
  modal(h);
}
function vrShell(){
  var s=VR.s,h='<h3>🎬 '+esc(s.chName||'الروم المسجّل')+'</h3>';
  h+='<div class="center" style="margin:6px 0 10px"><button class="btn rec-wide" onclick="vrRoomOpen()">🖥️ تحويل للنافذة الجديدة</button></div>';
  h+='<div class="rp-clock" id="rp-clock">--</div>';
  h+='<div style="text-align:center;font-size:12px;color:var(--muted)"><span id="vr-el">0:00</span> / '+vrMS(VR.span)+' <span id="vr-now" style="color:#4ade80"></span></div>';
  h+='<div id="vr-lanes" style="position:relative;direction:ltr;margin:10px 0 4px"><div id="vr-rng" style="position:absolute;top:0;bottom:0;left:0;width:0;background:rgba(250,204,21,.13);border-left:1px solid #facc15;border-right:1px solid #facc15;pointer-events:none;z-index:1;display:none"></div><div id="vr-ph" style="position:absolute;top:0;bottom:0;left:0;width:2px;background:#fff;pointer-events:none;z-index:2"></div>';
  VR.att.forEach(function(p){
    var bars='';
    p.stays.forEach(function(st){
      var a=Math.max(0,st.start-s.startedAt),b=((st.end||VR.E)-s.startedAt);
      bars+='<div class="vr-pres" style="left:'+(a/VR.span*100)+'%;width:'+(Math.max(0.3,(b-a)/VR.span*100))+'%"></div>';
    });
    (VR.iv[p.uid]||[]).forEach(function(x){
      bars+='<div class="vr-sp" style="background:'+p.col+';left:'+(x[0]/VR.span*100)+'%;width:'+(Math.max(0.35,(x[1]-x[0])/VR.span*100))+'%"></div>';
    });
    var pres=p.stays.map(function(st){return vrT(st.start)+' ← '+(st.end?vrT(st.end):'لين النهاية');}).join(' • ');
    h+='<div class="vr-lane"><div class="vr-lh"><span><span style="color:'+p.col+'">●</span> <b>'+esc(p.name)+'</b> <span class="muted" style="font-size:10px">'+esc(pres)+'</span></span><button class="btn sm gray" id="vr-b-'+p.uid+'" onclick="vrSel(\''+p.uid+'\')">🎧 اسمعه</button></div><div class="vr-bar" onclick="vrLaneClick(event,this)">'+bars+'</div></div>';
  });
  h+='</div>';
  h+='<input type="range" id="vr-seek" min="0" max="'+VR.span+'" step="100" value="0" style="width:100%;direction:ltr" oninput="vrDrag(this.value)" onchange="vrCommit(this.value)">';
  h+='<div class="row" style="justify-content:center;gap:6px;margin:8px 0"><button class="btn gray sm" onclick="vrSkip(-10000)">⏪ 10</button><button class="btn sm" id="vr-pp" onclick="vrToggle()">▶️ تشغيل</button><button class="btn gray sm" onclick="vrSkip(10000)">10 ⏩</button><button class="btn gray sm" id="vr-sp" onclick="vrSpeed()">×1</button></div>';
  h+='<div id="vr-listen" class="muted" style="text-align:center;font-size:12px;margin-bottom:8px"></div>';
  h+='<div class="card" style="padding:8px 12px;margin:6px 0"><div style="font-size:13px;font-weight:700;margin-bottom:6px">✂️ تحديد مقطع</div>'
    +'<div class="row" style="gap:6px;flex-wrap:wrap;direction:ltr;justify-content:center"><input id="vr-r0" placeholder="من 0:00" style="width:78px;text-align:center" onchange="vrRangeInput(0,this.value)"><button class="btn gray sm" onclick="vrRangeSet(0)">📍 من هنا</button><button class="btn gray sm" onclick="vrRangeSet(1)">🏁 إلى هنا</button><input id="vr-r1" placeholder="إلى 0:00" style="width:78px;text-align:center" onchange="vrRangeInput(1,this.value)"></div>'
    +'<div class="row" style="justify-content:center;gap:6px;margin-top:6px"><button class="btn sm" onclick="vrRangePlay()">▶️ شغّل المقطع</button><button class="btn gray sm" onclick="vrRangeClear()">🧹 مسح</button></div>'
    +(s.hasAudio?('<div class="row" style="justify-content:center;gap:6px;margin-top:6px"><button class="btn sm" id="vr-cut-go" onclick="vrCutExport()">⬇️ تحميل MP3</button></div><div id="vr-cut-st" class="muted" style="text-align:center;font-size:12px;min-height:16px;margin-top:4px"></div>'):'')+'</div>';
  h+='<div class="card" style="padding:8px 12px;margin:6px 0"><div id="vr-who-t" style="font-size:13px;font-weight:700;margin-bottom:6px"></div><div id="vr-who"></div></div>';
  h+='<div class="row" style="justify-content:center;margin-top:8px"><button class="btn danger sm" onclick="vrClose()">✖ إغلاق</button></div>';
  return h;
}
function vrStart(){
  if(!VR||VR.timer)return;
  modal(vrShell());
  VR.last=Date.now();
  VR.timer=setInterval(vrTick,100);
  vrSelPaint();vrRangePaint();vrPaint();
  if(VR.s.hasAudio){if(VR.autoClip&&VR.r0!=null){VR.autoClip=false;vrRangePlay();}else vrPlay();}
}
function vrOff(k){return k==='mix'?0:(Number(VR.s.tracks[k])||0);}
function vrKeys(){
  var ks=[];
  Object.keys(VR.sel).forEach(function(u){if(VR.sel[u]&&VR.s.tracks[u]!==undefined)ks.push(u);});
  return ks.length?ks:['mix'];
}
function vrEl(k){
  var a=VR.els[k];if(a)return a;
  a=new Audio();a.preload='auto';
  a.src='/api/voice/'+encodeURIComponent(VR.sid)+'/audio?v=2'+(k==='mix'?'':'&u='+encodeURIComponent(k));
  a.playbackRate=VR.rate;
  a.onerror=function(){if(VR&&!VR.errShown){VR.errShown=true;toast('تعذر تشغيل الصوت');}};
  VR.els[k]=a;return a;
}
function vrPlayEl(a,t){
  try{if(Math.abs(a.currentTime-t)>0.05)a.currentTime=Math.max(0,t);}catch(e){}
  var p=a.play();if(p&&p.catch)p.catch(function(){});
}
function vrSync(dt){
  if(!VR.s.hasAudio){VR.T+=dt*VR.rate;return;}
  var keys=vrKeys(),i,k,a,t;
  for(k in VR.els){if(keys.indexOf(k)<0&&!VR.els[k].paused){try{VR.els[k].pause();}catch(e){}}}
  var master=null;
  for(i=0;i<keys.length;i++){if(VR.T>=vrOff(keys[i])){master=keys[i];break;}}
  if(master===null){VR.T+=dt*VR.rate;return;}
  a=vrEl(master);
  if(a.paused&&!a.ended){vrPlayEl(a,(VR.T-vrOff(master))/1000);}
  else if(!a.paused&&!a.seeking){VR.T=Math.min(VR.span,a.currentTime*1000+vrOff(master));}
  if(a.ended)VR.T=VR.span;
  for(i=0;i<keys.length;i++){
    k=keys[i];if(k===master)continue;
    var el=vrEl(k);t=(VR.T-vrOff(k))/1000;
    if(t<0){if(!el.paused)el.pause();continue;}
    if(el.paused&&!el.ended)vrPlayEl(el,t);
    else if(Math.abs(el.currentTime-t)>0.3){try{el.currentTime=t;}catch(e){}}
  }
}
function vrPlay(){
  if(!VR)return;
  if(VR.T>=VR.span-50)vrSeekTo(0);
  VR.playing=true;VR.last=Date.now();vrSync(0);vrPaint();
}
function vrPause(){
  if(!VR)return;
  VR.playing=false;
  for(var k in VR.els){try{VR.els[k].pause();}catch(e){}}
  vrPaint();
}
function vrToggle(){if(!VR)return;if(VR.playing)vrPause();else{VR.clip=false;vrPlay();}}
function vrSeekTo(ms){
  if(!VR)return;
  VR.T=Math.max(0,Math.min(VR.span,ms));
  for(var k in VR.els)vrSeekEl(k,VR.els[k],(VR.T-vrOff(k))/1000);
  if(VR.playing)vrSync(0);
  vrPaint();
}
function vrSeekEl(k,a,t){
  t=Math.max(0,t);
  var tok=(a._sk=(a._sk||0)+1),tries=0;
  var fix=function(){
    a.removeEventListener('seeked',fix);
    if(!VR||VR.els[k]!==a||a._sk!==tok)return;
    if(Math.abs(a.currentTime-t)>1){
      if(tries<2){tries++;a.addEventListener('seeked',fix);try{a.currentTime=t;}catch(e){}return;}
      if(k===vrKeys()[0]){VR.T=Math.max(0,Math.min(VR.span,a.currentTime*1000+vrOff(k)));vrPaint();}   // الصوت ما وصل للمكان — الصورة تتبعه بدل ما تفترق عنه
    }
  };
  a.addEventListener('seeked',fix);
  try{a.currentTime=t;}catch(e){}
}
function vrSkip(d){if(VR){VR.clip=false;vrSeekTo(VR.T+d);}}
function vrDrag(v){if(!VR)return;VR.drag=true;VR.dragT=Number(v);var c=$('rp-clock');if(c)c.textContent=vrT(VR.s.startedAt+VR.dragT);var e=$('vr-el');if(e)e.textContent=vrMS(VR.dragT);var ph=$('vr-ph');if(ph)ph.style.left=(VR.dragT/VR.span*100)+'%';}
function vrCommit(v){if(!VR)return;VR.drag=false;VR.clip=false;vrSeekTo(Number(v));}
function vrLaneClick(e,el){
  if(!VR)return;
  var r=el.getBoundingClientRect();
  var x=((e.clientX-r.left)/r.width)*VR.span;
  VR.clip=false;vrSeekTo(x);
}
function vrSpeed(){
  if(!VR)return;
  VR.rate=VR.rate===1?1.5:(VR.rate===1.5?2:1);
  for(var k in VR.els)VR.els[k].playbackRate=VR.rate;
  var b=$('vr-sp');if(b)b.textContent='×'+VR.rate;
}
function vrSel(u){
  if(!VR)return;
  if(VR.s.tracks[u]===undefined){toast('ما فيه صوت منفصل لهذا الشخص (جلسة قديمة أو ما تكلم)');return;}
  VR.sel[u]=!VR.sel[u];
  vrSelPaint();
  if(VR.playing)vrSync(0);
}
function vrSelAll(){if(!VR)return;VR.sel={};vrSelPaint();if(VR.playing)vrSync(0);}
function vrSelPaint(){
  if(!VR)return;
  var names=[];
  VR.att.forEach(function(p){
    var on=!!VR.sel[p.uid]&&VR.s.tracks[p.uid]!==undefined;
    var b=$('vr-b-'+p.uid);
    if(b){b.className='btn sm'+(on?'':' gray');b.textContent=on?'🎧 ✓ يسمعه':'🎧 اسمعه';}
    if(on)names.push(p.name);
  });
  var l=$('vr-listen');
  if(l){
    if(!VR.s.hasAudio)l.innerHTML='';
    else if(names.length)l.innerHTML='🔊 تسمع: <b>'+esc(names.join('، '))+'</b> فقط — <a href="#" onclick="vrSelAll();return false" style="color:var(--gold-soft)">رجّع الكل</a>';
    else l.innerHTML='🔊 تسمع: الكل (مختلط)';
  }
}
function vrRangeSet(w){
  if(!VR)return;
  if(w===0)VR.r0=Math.round(VR.T);else VR.r1=Math.round(VR.T);
  if(VR.r0!=null&&VR.r1!=null&&VR.r1<VR.r0){var t=VR.r0;VR.r0=VR.r1;VR.r1=t;}
  vrRangePaint();
}
function vrRangeInput(w,val){
  if(!VR)return;
  var ms=vrParse(val);
  if(ms===null){vrRangePaint();return;}
  ms=Math.max(0,Math.min(VR.span,ms));
  if(w===0)VR.r0=ms;else VR.r1=ms;
  if(VR.r0!=null&&VR.r1!=null&&VR.r1<VR.r0){var t=VR.r0;VR.r0=VR.r1;VR.r1=t;}
  vrRangePaint();
}
function vrRangeClear(){if(!VR)return;VR.r0=null;VR.r1=null;VR.clip=false;vrRangePaint();}

/* ✂️ قص مقطع من تسجيل الروم الصوتي وتحميله MP3 */
function vrCutLoadLame(){
  if(window.lamejs)return Promise.resolve();
  var urls=['https://cdnjs.cloudflare.com/ajax/libs/lamejs/1.2.1/lame.min.js','https://cdn.jsdelivr.net/npm/lamejs@1.2.1/lame.min.js'];
  var go=function(i){
    if(i>=urls.length)return Promise.reject(new Error('lame'));
    return new Promise(function(ok,no){
      var s=document.createElement('script');
      s.src=urls[i];
      s.onload=function(){if(window.lamejs)ok();else no(new Error('lame'));};
      s.onerror=function(){no(new Error('lame'));};
      document.head.appendChild(s);
    }).catch(function(){return go(i+1);});
  };
  return go(0);
}
function vrCutWav(pcm,rate){
  var n=pcm.length,buf=new ArrayBuffer(44+n*2),v=new DataView(buf),i;
  function w(o,s){for(var k=0;k<s.length;k++)v.setUint8(o+k,s.charCodeAt(k));}
  w(0,'RIFF');v.setUint32(4,36+n*2,true);w(8,'WAVE');w(12,'fmt ');v.setUint32(16,16,true);v.setUint16(20,1,true);v.setUint16(22,1,true);
  v.setUint32(24,rate,true);v.setUint32(28,rate*2,true);v.setUint16(32,2,true);v.setUint16(34,16,true);w(36,'data');v.setUint32(40,n*2,true);
  for(i=0;i<n;i++)v.setInt16(44+i*2,pcm[i],true);
  return new Blob([buf],{type:'audio/wav'});
}
async function vrCutExport(){
  if(!VR||VR.cutBusy)return;
  if(VR.r0==null){toast('حدد بداية المقطع أول (📍 من هنا)');return;}
  var a=Math.max(0,Math.round(VR.r0)),b=VR.r1!=null?Math.round(VR.r1):VR.span;
  if(b<=a){toast('نهاية المقطع لازم تكون بعد بدايته');return;}
  if(b-a>3600000){toast('اختر مقطع أقل من ساعة');return;}
  var keys=vrKeys(),key=keys.length===1?keys[0]:'mix';
  var off=vrOff(key),url='/api/voice/'+encodeURIComponent(VR.sid)+'/audio?v=2'+(key==='mix'?'':'&u='+encodeURIComponent(key));
  var btn=$('vr-cut-go'),st=$('vr-cut-st');
  var say=function(t){if(st)st.textContent=t;};
  VR.cutBusy=true;if(btn)btn.disabled=true;
  var ctx=null;
  try{
    say('جاري تحميل الصوت...');
    var resp=await fetch(url,{credentials:'same-origin'});
    if(!resp.ok)throw new Error('تعذر تحميل التسجيل');
    var ab=await resp.arrayBuffer();
    var AC=window.AudioContext||window.webkitAudioContext;
    try{ctx=new AC({sampleRate:22050});}catch(e){ctx=new AC();}
    var buf=await new Promise(function(ok,no){
      var pr=ctx.decodeAudioData(ab,ok,no);
      if(pr&&pr.catch)pr.catch(no);
    });
    var rate=buf.sampleRate;
    var s0=Math.max(0,Math.round((a-off)/1000*rate)),s1=Math.max(s0,Math.round((b-off)/1000*rate));
    s0=Math.min(s0,buf.length);s1=Math.min(s1,buf.length);
    var n=Math.max(1,s1-s0),pcm=new Int16Array(n);
    var c0=buf.getChannelData(0),c1=buf.numberOfChannels>1?buf.getChannelData(1):null;
    for(var i=0;i<n;i++){
      var idx=s0+i;
      var v=idx<buf.length?(c1?(c0[idx]+c1[idx])/2:c0[idx]):0;
      if(v>1)v=1;else if(v<-1)v=-1;
      pcm[i]=v<0?v*32768:v*32767;
    }
    say('جاري التحويل إلى MP3...');
    var blob=null,ext='mp3';
    try{
      await vrCutLoadLame();
      var enc=new lamejs.Mp3Encoder(1,rate,64),out=[],step=1152*10;
      for(var p=0,q=0;p<pcm.length;p+=step,q++){
        var d=enc.encodeBuffer(pcm.subarray(p,p+step));
        if(d.length)out.push(d);
        if(q%20===19)await new Promise(function(ok){setTimeout(ok,0);});
      }
      var f=enc.flush();
      if(f.length)out.push(f);
      blob=new Blob(out,{type:'audio/mpeg'});
    }catch(e){
      blob=vrCutWav(pcm,rate);ext='wav';
      toast('تعذر تحميل مشفّر MP3، تم التحميل بصيغة WAV');
    }
    var dlUrl=URL.createObjectURL(blob),el=document.createElement('a');
    el.href=dlUrl;
    el.download='voice_'+(VR.sid||'rec')+'_'+Math.round(a/1000)+'s-'+Math.round(b/1000)+'s.'+ext;
    document.body.appendChild(el);el.click();el.remove();
    setTimeout(function(){URL.revokeObjectURL(dlUrl);},10000);
    say('✅ تم التحميل ('+vrDur(b-a)+')');
  }catch(e){
    say('');
    toast(e&&e.message?e.message:'تعذر قص التسجيل');
  }finally{
    VR.cutBusy=false;if(btn)btn.disabled=false;
    try{if(ctx)ctx.close();}catch(e){}
  }
}
function vrRangePlay(){
  if(!VR)return;
  if(VR.r0==null){toast('حدد بداية المقطع أول');return;}
  if(VR.r1==null||VR.r1<=VR.r0)VR.r1=VR.span;
  VR.clip=true;vrRangePaint();vrSeekTo(VR.r0);
  if(!VR.playing)vrPlay();
}
function vrTalk(a,b){
  var out=[];
  VR.att.forEach(function(p){
    var iv=VR.iv[p.uid]||[],tot=0,turns=0,first=null;
    for(var i=0;i<iv.length;i++){var x=Math.max(a,iv[i][0]),y=Math.min(b,iv[i][1]);if(y>x){tot+=y-x;turns++;if(first===null)first=x;}}
    if(tot>0)out.push({p:p,tot:tot,turns:turns,first:first});
  });
  out.sort(function(m,n){return n.tot-m.tot;});
  return out;
}
function vrRangePaint(){
  if(!VR)return;
  var a=VR.r0!=null?VR.r0:0,b=VR.r1!=null?VR.r1:VR.span;
  if(b<a)b=a;
  var i0=$('vr-r0'),i1=$('vr-r1');
  if(i0&&document.activeElement!==i0)i0.value=VR.r0!=null?vrMS(VR.r0):'';
  if(i1&&document.activeElement!==i1)i1.value=VR.r1!=null?vrMS(VR.r1):'';
  var rg=$('vr-rng');
  if(rg){
    if(VR.r0!=null){rg.style.display='block';rg.style.left=(a/VR.span*100)+'%';rg.style.width=(Math.max(0.3,(b-a)/VR.span*100))+'%';}
    else rg.style.display='none';
  }
  var t=$('vr-who-t'),w=$('vr-who');
  if(!t||!w)return;
  var ranged=VR.r0!=null||VR.r1!=null;
  t.textContent=ranged?('👥 مين تكلم من '+vrMS(a)+' إلى '+vrMS(b)):'👥 مين تكلم (كل الجلسة)';
  var list=vrTalk(a,b);
  if(!list.length){w.innerHTML='<p class="muted center" style="font-size:12px">ما أحد تكلم في هذا الوقت</p>';return;}
  var h='';
  list.forEach(function(x){
    h+='<div class="rp-row"><span><span style="color:'+x.p.col+'">●</span> '+esc(x.p.name)+' <span class="muted" style="font-size:11px">'+esc(vrDur(x.tot))+' • '+x.turns+' مرة</span></span><button class="btn sm gray" onclick="vrSolo(\''+x.p.uid+'\','+Math.max(0,x.first-300)+')">🎧 اسمعه</button></div>';
  });
  w.innerHTML=h;
}
function vrSolo(u,at){
  if(!VR)return;
  if(VR.s.tracks[u]===undefined){toast('ما فيه صوت منفصل لهذا الشخص (جلسة قديمة)');return;}
  VR.sel={};VR.sel[u]=true;vrSelPaint();
  VR.clip=false;vrSeekTo(at);
  if(!VR.playing)vrPlay();
}
function vrPaint(){
  if(!VR)return;
  var c=$('rp-clock');if(!c)return;
  if(!VR.drag){
    c.textContent=vrT(VR.s.startedAt+VR.T);
    var e=$('vr-el');if(e)e.textContent=vrMS(VR.T);
    var sk=$('vr-seek');if(sk)sk.value=VR.T;
    var ph=$('vr-ph');if(ph)ph.style.left=(VR.T/VR.span*100)+'%';
  }
  var b=$('vr-pp');if(b)b.textContent=VR.playing?'⏸️ إيقاف':(VR.T>=VR.span-50?'🔄 من البداية':'▶️ تشغيل');
  var now=[];
  VR.att.forEach(function(p){
    var iv=VR.iv[p.uid]||[];
    for(var i=0;i<iv.length;i++){if(VR.T>=iv[i][0]&&VR.T<=iv[i][1]){now.push(p.name);break;}}
  });
  var n=$('vr-now');if(n)n.textContent=now.length?('🎤 '+now.join('، ')):'';
  if($('vrroom'))vrRoomPaint();
}
function vrTick(){
  if(!VR)return;
  if(!$('rp-clock')){vrStop();return;}
  var nw=Date.now(),dt=nw-VR.last;VR.last=nw;
  if(VR.playing&&!VR.drag){
    vrSync(dt);
    if(VR.clip&&VR.r1!=null&&VR.T>=VR.r1){VR.T=VR.r1;VR.clip=false;vrPause();}
    else if(VR.T>=VR.span-50){VR.T=VR.span;vrPause();}
  }
  vrPaint();
}
async function api(url,opt){
  var r=await fetch(url,Object.assign({headers:{'Content-Type':'application/json'}},opt||{}));
  var j=await r.json().catch(function(){return {};});
  if(r.status===401){
    if(j.error==='تم سحب صلاحيتك'){showDismissed();throw new Error(j.error);}
    location.href='/';throw new Error('غير مصرح');
  }
  if(!r.ok)throw new Error(j.error||'صار خطأ');
  return j;
}
function showDismissed(){
  try{if(S.es)S.es.close();}catch(e){}
  clearInterval(S.timer);closeModal();
  if($('dismissed'))return;
  var o=document.createElement('div');o.id='dismissed';
  o.style.cssText='position:fixed;top:0;left:0;right:0;bottom:0;z-index:99999;background:#050d1a;display:flex;align-items:center;justify-content:center;padding:20px;overflow:auto';
  o.innerHTML='<div class="auth-card deny"><div class="ico">🚫</div><h1>تم فصلك</h1><p>تم فصلك من الأمن السيبراني وسُحبت رتبتك.<br>ما تقدر تستخدم اللوحة بعد الحين.</p><a class="btn gray" href="/auth/logout">خروج</a></div>';
  document.body.appendChild(o);
}
function lockScroll(){
  if(S.locked)return;
  S.locked=true;S.lockY=window.pageYOffset||document.documentElement.scrollTop||0;
  var b=document.body;b.style.position='fixed';b.style.top='-'+S.lockY+'px';b.style.left='0';b.style.right='0';b.style.width='100%';
}
function unlockScroll(){
  if(!S.locked)return;
  if($('ov'))return;
  S.locked=false;
  var b=document.body;b.style.position='';b.style.top='';b.style.left='';b.style.right='';b.style.width='';
  window.scrollTo(0,S.lockY||0);
}
function modal(html){var old=$('ov');if(old)old.remove();var o=document.createElement('div');o.className='ov';o.id='ov';o.innerHTML='<div class="modal">'+html+'</div>';o.addEventListener('mousedown',function(e){if(e.target===o)closeModal();});document.body.appendChild(o);lockScroll();}
function closeModal(){if(typeof TK!=='undefined'&&TK)tkStop('');var o=$('ov');if(o)o.remove();unlockScroll();}
function ask(msg){return new Promise(function(res){modal('<h3>تأكيد</h3><p style="line-height:1.8;margin-bottom:16px;white-space:pre-line">'+esc(msg)+'</p><div class="row" style="justify-content:flex-start"><button class="btn danger" id="ask-y">تأكيد</button><button class="btn gray" id="ask-n">إلغاء</button></div>');$('ask-y').onclick=function(){closeModal();res(true);};$('ask-n').onclick=function(){closeModal();res(false);};});}

/* ── التنقل ── */
function pagesList(){if(S.ext)return [['xlog','📜 اللوق'],['xrec','🎙️ التسجيلات'],['xbots','🤖 البوتات'],['xroles','👥 الرتب'],['xchans','💬 الشاتات'],['xbans','🔨 الباندات'],['xexit','↩️ رجوع للأساسي']].filter(function(p){return !(p[0]==='xlog'&&S.ext.mode==='rec')&&!(p[0]==='xrec'&&S.ext.mode==='log');});var p=PAGES.slice();p.push(['live','🔴 التسجيلات المباشرة']);if(S.level==='full'||S.level==='mgr')p.push(['members','👥 الأعضاء']);if(S.level==='full')p.push(['prof','🤬 قائمة السب']);if(S.recAdmin){p.push(['rec','🎙️ بوت تسجيل الرومات']);p.push(['chans','🗂️ الرومات']);p.push(['srv','🌐 السيرفرات']);}return p;}
function buildNav(){
  var wb=$('wbar');if(wb)wb.style.display='flex';
  var list=pagesList();
  $('navlinks').innerHTML=list.map(function(p){return '<button class="'+(S.page===p[0]?'on':'')+'" onclick="go(\''+p[0]+'\')">'+p[1]+'</button>';}).join('');
  $('drawer-items').innerHTML=list.map(function(p){return '<button class="item '+(S.page===p[0]?'on':'')+'" onclick="go(\''+p[0]+'\')">'+p[1]+'</button>';}).join('');
}
function openDrawer(){$('drawer').classList.add('open');$('dov').classList.add('open');}
function closeDrawer(){$('drawer').classList.remove('open');$('dov').classList.remove('open');}
function go(p){S.page=p;closeDrawer();clearInterval(S.timer);buildNav();render();}
function render(){if(S.ext){pgExt();return;}if((S.page==='rec'||S.page==='chans'||S.page==='srv')&&!S.recAdmin)S.page='logs';if(S.page==='prof'&&S.level!=='full')S.page='logs';var f={srv:pgSrv,logs:pgLogs,prof:pgProf,stats:pgStats,bots:pgBots,perms:pgPerms,bans:pgBans,members:pgMembers,rec:pgRec,chans:pgChans,live:pgLive}[S.page];f();}

/* ══ اللوق ══ */
function openBackfill(){
  modal('<h3>🔄 استرجاع الفائت من سجل ديسكورد</h3><p class="muted" style="line-height:1.9;font-size:13px">يقرأ سجل ديسكورد الرسمي ويضيف للوق اللي ما انسجّل وقت ما كان البوت طافي. اللي موجود أصلاً ما يتكرر.<br>⚠️ نص الرسائل المحذوفة ما يرجع (ديسكورد ما يحتفظ به)، لكن يتسجّل من حذف وفي أي روم وكم رسالة.</p>'
   +'<p style="margin:10px 0 6px;font-weight:bold">اختر المدة:</p><div class="row" style="justify-content:flex-start;flex-wrap:wrap">'
   +[[6,'آخر 6 ساعات'],[12,'آخر 12 ساعة'],[24,'آخر 24 ساعة'],[72,'آخر 3 أيام'],[168,'آخر أسبوع'],[720,'آخر 30 يوم']].map(function(x){return '<button class="btn sm" onclick="runBackfill('+x[0]+')">'+x[1]+'</button>';}).join('')
   +'</div><div class="row" style="justify-content:flex-start;margin-top:14px"><button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
}
async function runBackfill(h){
  modal('<h3>🔄 جاري استرجاع الفائت...</h3><div class="card center muted">يقرأ سجل ديسكورد، ممكن ياخذ دقيقة — لا تسكّر الصفحة</div>');
  try{
    var j=await api('/api/catchup',{method:'POST',body:JSON.stringify({hours:h})});
    var sevAr={high:'خطير',medium:'متوسط',low:'منخفض'};
    var pb=j.probot;
    var pbCard=(pb&&pb.ops)?'<div class="card" style="border-color:#f59e0b;background:rgba(245,158,11,0.08);margin:8px 0"><h3 style="margin-bottom:6px">🧹 مسح رسائل ProBot</h3><div><b>'+pb.ops+'</b> عملية مسح • <b>'+pb.messages+'</b> رسالة انمسحت</div>'
      +((pb.byUser&&pb.byUser.length)?'<div class="muted" style="font-size:12px;margin:8px 0 2px">👤 من مسح:</div>'+pb.byUser.map(function(u){return '<div class="prow"><span>'+esc(u.user)+'</span><b>'+u.messages+' رسالة ('+u.ops+' مسح)</b></div>';}).join(''):'')+'<div class="muted" style="font-size:12px;margin:8px 0 2px">💬 في أي روم:</div>'+pb.byChannel.map(function(c){return '<div class="prow"><span>#'+esc(c.channel)+'</span><b>'+c.messages+' رسالة ('+c.ops+' مسح)</b></div>';}).join('')+'</div>':'';
    var evs=j.events.slice().sort(function(a,b){return (b.probot?1:0)-(a.probot?1:0);});
    var list=evs.map(function(e){
      return '<div class="card" onclick="openEv(\''+e.id+'\')" style="cursor:pointer;margin:8px 0;padding:12px'+(e.probot?';border-color:#f59e0b':'')+'"><div class="log-title"><span>'+esc(e.title)+'</span>'
       +(e.probot?'<span class="badge medium">🧹 ProBot</span>':'')
       +(e.kind==='suspicious'?'<span class="badge '+esc(e.severity)+'">⚠️ مشبوهة — '+(sevAr[e.severity]||esc(e.severity))+'</span>':'')+'</div>'
       +(e.details?'<div class="log-det">'+esc(e.details)+'</div>':'')
       +'<div class="log-meta">🕒 '+fmt(e.createdAt)+(e.actor?' &nbsp;•&nbsp; 👤 '+esc(e.actor):'')+(e.target?' &nbsp;•&nbsp; 🎯 '+esc(e.target):'')+'</div>'
       +(e.hasMsgs?'<div style="margin-top:8px"><button class="btn sm gray" onclick="event.stopPropagation();showMsgs(\''+e.id+'\')">📄 عرض الرسائل</button></div>':'')+'</div>';
    }).join('')||'<div class="card center muted">ما فيه شي ناقص — كل اللي في سجل ديسكورد مسجّل أصلاً.<br>اللي استرجعته قبل تقدر تشوفه من اللوق (فلتر 🔄 المسترجعة فقط).</div>';
    modal('<h3>🔄 العمليات المسترجعة ('+j.n+')</h3><p class="muted" style="font-size:12px;margin-bottom:6px">المدة: آخر '+j.hours+' ساعة'+(j.n>=300?' — معروض أحدث 300':'')+'</p>'
     +'<div style="max-height:58vh;overflow-y:auto">'+pbCard+list+'</div>'
     +'<div class="row" style="justify-content:flex-start;margin-top:14px"><button class="btn" onclick="showRecovered()">📜 إظهار في اللوق</button><button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
  }catch(e){closeModal();toast(e.message);}
}
function showRecovered(){
  closeModal();
  S.cu=true;S.unres=false;S.q='';S.cat='';S.tf=null;
  if(S.page!=='logs'){go('logs');return;}
  var c=$('f-cu');if(c)c.checked=true;var u=$('f-un');if(u)u.checked=false;var fq=$('f-q');if(fq)fq.value='';var fc=$('f-cat');if(fc)fc.value='';
  renderTf();loadEvents();
}
function pgLogs(){
  var opts=CATS.map(function(c){return '<option value="'+c[0]+'"'+(S.cat===c[0]?' selected':'')+'>'+c[1]+'</option>';}).join('');
  $('main').innerHTML='<h2>📜 اللوق الشامل</h2><button class="btn" style="width:100%;margin-bottom:12px" onclick="exPick()">🌐 السيرفرات</button><div class="card"><div class="filters">'
   +'<input id="f-q" placeholder="🔎 شخص (اسم/آيدي) أو وقت وتاريخ" value="'+esc(S.q)+'">'
   +'<select id="f-cat">'+opts+'</select>'
   +'<label class="chk"><input type="checkbox" id="f-un"'+(S.unres?' checked':'')+'> غير المحلولة فقط</label>'
   +'<label class="chk"><input type="checkbox" id="f-cu"'+(S.cu?' checked':'')+'> 🔄 المسترجعة فقط</label>'
   +(S.level==='full'?'<button class="btn sm gray" onclick="openBackfill()">🔄 استرجاع الفائت</button>':'')+'</div><div style="margin-top:10px"><button class="btn sm gray" onclick="openTf()">🕒 فلتر الوقت</button></div></div><div class="tfbar" id="tfbar"></div>'
   +'<div id="evlist"><div class="card center muted">جاري التحميل...</div></div><div class="center"><button class="btn gray" id="more" style="display:none" onclick="moreEvents()">تحميل المزيد</button></div>';
  renderTf();
  var t;$('f-q').oninput=function(){S.q=this.value;clearTimeout(t);t=setTimeout(loadEvents,350);};
  $('f-cat').onchange=function(){S.cat=this.value;loadEvents();};
  $('f-un').onchange=function(){S.unres=this.checked;loadEvents();};
  $('f-cu').onchange=function(){S.cu=this.checked;loadEvents();};
  $('evlist').onclick=function(ev){
    if(ev.target.closest('button,a,img,input,select,.log-act'))return;
    if(window.getSelection&&String(window.getSelection()))return;
    if(S.swiped&&Date.now()-S.swiped<500)return;
    var it=ev.target.closest('.log-item');if(it&&it.getAttribute('data-id'))openEv(it.getAttribute('data-id'));
  };
  swipeInit($('evlist'));
  loadEvents();
  S.timer=setInterval(function(){loadEvents(true);},6000);
}
// ── فلتر الوقت (بتوقيت الرياض) ──
var RY=10800000,DAYMS=86400000,TFQ=[['h1','⏱️ آخر ساعة'],['h6','⏱️ آخر 6 ساعات'],['today','📅 اليوم'],['yest','📅 أمس'],['d3','📅 آخر 3 أيام'],['week','📅 هذا الأسبوع']],tfMode='r',tfPR=15;
function pad2(n){return (n<10?'0':'')+n;}
function ryStart(ms){return Math.floor((ms+RY)/DAYMS)*DAYMS-RY;}
function ryDate(ms){return new Date(ms+RY).toISOString().slice(0,10);}
function ryMs(d,h,m){return new Date(d+'T'+pad2(h)+':'+pad2(m)+':00+03:00').getTime();}
function tl(ms){try{return new Date(ms).toLocaleTimeString('ar-SA-u-nu-latn',{timeZone:'Asia/Riyadh',hour12:true,hour:'numeric',minute:'2-digit'});}catch(e){return new Date(ms).toLocaleTimeString();}}
function dayWord(d){
  if(d===ryDate(Date.now()))return 'اليوم';
  if(d===ryDate(Date.now()-DAYMS))return 'أمس';
  try{return new Date(d+'T12:00:00+03:00').toLocaleDateString('ar-SA-u-ca-gregory-nu-latn',{timeZone:'Asia/Riyadh',day:'numeric',month:'long'});}catch(e){return d;}
}
function tfRange(){
  var t=S.tf;if(!t)return null;
  var n=Date.now(),s=ryStart(n);
  if(t.k==='h1')return {from:n-3600000};
  if(t.k==='h6')return {from:n-21600000};
  if(t.k==='today')return {from:s};
  if(t.k==='yest')return {from:s-DAYMS,to:s};
  if(t.k==='d3')return {from:s-2*DAYMS};
  if(t.k==='week')return {from:s-new Date(n+RY).getUTCDay()*DAYMS};
  return {from:t.from,to:t.to};
}
function renderTf(){
  var b=$('tfbar');if(!b)return;
  b.innerHTML=S.tf?'<div class="tfpill"><span>'+esc(S.tf.label)+'</span><button onclick="clearTf()" aria-label="إزالة الفلتر">✕</button></div>':'';
}
function clearTf(){S.tf=null;renderTf();loadEvents();}
function setTf(o){S.tf=o;closeModal();renderTf();loadEvents();}
function hrOpts(none,sel){
  var h='';if(none)h+='<option value="">بدون</option>';
  for(var i=0;i<24;i++)h+='<option value="'+i+'"'+(sel===i?' selected':'')+'>'+((i%12)||12)+(i<12?' ص':' م')+'</option>';
  return h;
}
function minIn(id,v){return '<input type="number" id="'+id+'" min="0" max="59" step="1" inputmode="numeric" placeholder="دقيقة" value="'+v+'" onfocus="this.select()">';}
function mv(id){var n=parseInt($(id).value,10);return isNaN(n)?0:Math.max(0,Math.min(59,n));}
function openTf(){
  var now=Date.now(),td=ryDate(now),rh=new Date(now+RY).getUTCHours(),rm=new Date(now+RY).getUTCMinutes();
  tfMode='r';tfPR=15;
  var chips=TFQ.map(function(c,i){return '<button class="btn sm gray" onclick="tfQuick('+i+')">'+c[1]+'</button>';}).join('');
  modal('<h3>🕒 فلتر الوقت</h3><div class="muted" style="font-size:12px;text-align:center">بتوقيت السعودية</div>'
   +'<div class="tfchips">'+chips+'</div>'
   +'<div class="tftabs"><button class="btn sm" id="tft-r" onclick="tfTab(\'r\')">📆 من – إلى</button><button class="btn sm gray" id="tft-p" onclick="tfTab(\'p\')">🎯 ساعة محددة</button></div>'
   +'<div id="tf-r" class="tfgrid">'
     +'<div class="tfl">من يوم</div><input type="date" id="tf-d1" value="'+td+'" style="grid-column:1 / -1">'
     +'<div class="tfl">من الساعة</div><select id="tf-h1h">'+hrOpts(true,null)+'</select>'+minIn('tf-h1m',0)+''
     +'<div class="tfl">إلى يوم</div><input type="date" id="tf-d2" value="'+td+'" style="grid-column:1 / -1">'
     +'<div class="tfl">إلى الساعة</div><select id="tf-h2h">'+hrOpts(true,null)+'</select>'+minIn('tf-h2m',59)+''
   +'</div>'
   +'<div id="tf-p" class="tfgrid" style="display:none">'
     +'<div class="tfl">اليوم</div><input type="date" id="tf-pd" value="'+td+'" style="grid-column:1 / -1">'
     +'<div class="tfl">الساعة</div><select id="tf-ph">'+hrOpts(false,rh)+'</select>'+minIn('tf-pm',rm)+''
     +'<div class="tfl">المدى حولها</div><div class="tfpr" style="grid-column:1 / -1" id="tf-pr">'
       +[[5,'± 5 دقائق'],[15,'± 15 دقيقة'],[30,'± 30 دقيقة'],[60,'± ساعة']].map(function(x){return '<button class="btn sm '+(x[0]===15?'':'gray')+'" data-m="'+x[0]+'" onclick="tfPick(this)">'+x[1]+'</button>';}).join('')
     +'</div>'
   +'</div>'
   +'<div class="row" style="justify-content:flex-start;margin-top:16px"><button class="btn" onclick="tfApply()">تطبيق</button><button class="btn gray" onclick="closeModal()">إلغاء</button></div>');
}
function tfQuick(i){var c=TFQ[i];setTf({k:c[0],label:c[1]});}
function tfTab(m){
  tfMode=m;
  $('tf-r').style.display=m==='r'?'grid':'none';$('tf-p').style.display=m==='p'?'grid':'none';
  $('tft-r').className='btn sm'+(m==='r'?'':' gray');$('tft-p').className='btn sm'+(m==='p'?'':' gray');
}
function tfPick(b){
  tfPR=+b.getAttribute('data-m');
  [].slice.call($('tf-pr').querySelectorAll('button')).forEach(function(x){x.className='btn sm'+(x===b?'':' gray');});
}
function tfApply(){
  if(tfMode==='p'){
    var d=$('tf-pd').value;if(!d){toast('اختر اليوم');return;}
    var t=ryMs(d,+$('tf-ph').value,mv('tf-pm')),r=tfPR*60000;
    var f=t-r,e=t+r;
    var lb=ryDate(f)===ryDate(e)?'📅 '+dayWord(ryDate(f))+' • '+tl(f)+' – '+tl(e):'📅 '+dayWord(ryDate(f))+' '+tl(f)+' إلى '+dayWord(ryDate(e))+' '+tl(e);
    setTf({k:'custom',from:f,to:e+60000,label:lb});return;
  }
  var d1=$('tf-d1').value,d2=$('tf-d2').value;if(!d1||!d2){toast('اختر التاريخ');return;}
  var h1=$('tf-h1h').value,h2=$('tf-h2h').value;
  var from=h1===''?ryMs(d1,0,0):ryMs(d1,+h1,mv('tf-h1m'));
  var to=h2===''?ryMs(d2,0,0)+DAYMS:ryMs(d2,+h2,mv('tf-h2m'))+60000;
  if(to<=from){toast('النهاية لازم تكون بعد البداية');return;}
  var lb;
  if(h1===''&&h2==='')lb=d1===d2?'📅 '+dayWord(d1):'📅 من '+dayWord(d1)+' إلى '+dayWord(d2);
  else{
    var a=h1===''?'12:00 ص':tl(from),b=h2===''?'11:59 م':tl(to-60000);
    lb=d1===d2?'📅 '+dayWord(d1)+' • '+a+' – '+b:'📅 '+dayWord(d1)+' '+a+' إلى '+dayWord(d2)+' '+b;
  }
  setTf({k:'custom',from:from,to:to,label:lb});
}
function qs(before){var r=tfRange()||{};return '/api/events?q='+encodeURIComponent(S.q)+'&cat='+encodeURIComponent(S.cat)+'&unres='+(S.unres?1:0)+'&cu='+(S.cu?1:0)+(r.from?'&from='+r.from:'')+(r.to?'&to='+r.to:'')+(before?'&before='+before:'');}
async function loadEvents(silent){
  try{
    var j=await api(qs());
    var sig=j.events.map(function(e){return e._id+e.updatedAt+e.resolved+(e.inq?e.inq.status:'');}).join('|');
    if(silent&&sig===S.sig)return;
    S.sig=sig;S.events=j.events;drawEvents(j.events.length>=50);
  }catch(e){if(!silent)toast(e.message);}
}
async function moreEvents(){
  var last=S.events[S.events.length-1];if(!last)return;
  try{var j=await api(qs(new Date(last.createdAt).getTime()));S.events=S.events.concat(j.events);drawEvents(j.events.length>=50);}catch(e){toast(e.message);}
}
function drawEvents(more){
  var box=$('evlist');if(!box)return;
  box.innerHTML=S.events.length?S.events.map(evRow).join(''):'<div class="card center muted">ما فيه عمليات مطابقة</div>';
  $('more').style.display=more?'inline-block':'none';
}
function evRow(e){
  var sus=e.kind==='suspicious';
  var cls='log-item'+(sus?' sus '+e.severity:'')+(e.resolved?' fin':'')+((e.data&&e.data.watch)?' watchev':'');
  var badge=sus?(e.resolved?'<span class="badge done">✅ محلولة</span>':'<span class="badge '+(e.severity==='high'?'high':'medium')+'">⚠️ '+esc(RULE_AR[e.rule]||'مشبوهة')+'</span>'):'';
  if(e.data&&e.data.watch)badge='<span class="badge high">🔴 تحت المراقبة</span>'+badge;
  var meta='🕒 '+ago(e.createdAt)+' — '+fmt(e.createdAt);
  if(e.actorTag)meta='👤 '+esc(e.actorTag)+' &nbsp;•&nbsp; '+meta;
  if(e.targetTag&&e.cat!=='role'&&e.cat!=='channel')meta+=' &nbsp;•&nbsp; 🎯 '+esc(e.targetTag);
  if(e.resolved&&e.resolvedBy)meta+=' &nbsp;•&nbsp; حلّها: '+esc(e.resolvedBy);
  var acts='';
  if(e.hasMsgs)acts+='<button class="btn sm gray" onclick="showMsgs(\''+e._id+'\')">📄 عرض الرسائل</button>';
  if(e.data&&e.data.profanity&&e.data.sid){var _pa=Number(e.data.at)||new Date(e.createdAt).getTime();badge='<span class="badge high">🤬 سب'+(e.data.word?' — «'+esc(e.data.word)+'»':'')+'</span>'+badge;acts+='<button class="btn sm danger" onclick="vrOpen(\''+e.data.sid+'\','+_pa+')">🎧 مقطع السب (5 د قبل + 5 د بعد)</button><button class="btn sm gray" onclick="vrOpen(\''+e.data.sid+'\')">📼 التسجيل كامل</button>';}
  else if(e.data&&e.data.recRoom)acts+=e.data.sid?'<button class="btn sm" onclick="vrOpen(\''+e.data.sid+'\')">🎬 تسجيل توضيحي + صوت وصورة</button>':'<span class="badge low">بدون تسجيل</span>';
  if(e.data&&e.data.watch){
    if(S.level==='full'){
      acts+='<button class="btn sm danger" data-id="'+e._id+'" onclick="watchPunish(this.dataset.id)">⚖️ العقوبة المناسبة</button>';
      acts+=(e.data.sentHigh)?'<span class="badge done">✅ أُرسل للقيادة العليا</span>':'<button class="btn sm" data-id="'+e._id+'" onclick="watchHigh(this)">📨 إرسال للقيادة العليا</button>';
    }else acts+='<button class="btn sm" data-id="'+e._id+'" onclick="notifyLead(this.dataset.id,this)">🔔 إرسال للقيادة السيبرانية</button>';
  }
  if(sus&&S.level==='full'){
    if(e.remedy)acts+='<button class="btn sm danger" onclick="doRemedy(\''+e._id+'\',this)">'+esc(e.remedy.label)+'</button>';
    if(!e.resolved)acts+='<button class="btn sm ok" onclick="doResolve(\''+e._id+'\',this)">✅ حل العملية</button>';
  }else if(sus&&!e.resolved)acts+='<button class="btn sm" onclick="notifyLead(\''+e._id+'\',this)">🔔 إشعار القيادة</button>';
  var isReply=!!(e.data&&e.data.act==='inq_reply');
  if(e.cat==='role'&&e.actorId&&e.data&&e.data.act==='member_roles'&&String(e.details||'').indexOf('أُعطي')>-1){
    if(!e.inq){if(S.level==='full')acts+='<button class="btn sm" data-id="'+e._id+'" onclick="sendInq(this)">📩 إرسال رسالة للعضو</button>';}
    else acts+='<span class="badge '+(e.inq.status==='sent'?'medium':'done')+'">📩 '+(INQ_AR[e.inq.status]||'')+'</span>';
  }
  if(isReply&&e.inq){
    if(e.inq.status==='replied'){
      if(S.level==='full')acts+='<button class="btn sm ok" data-id="'+e.inq.id+'" onclick="decideInq(this,\'covenant\')">🤝 تم التعاهد</button><button class="btn sm danger" data-id="'+e.inq.id+'" onclick="decideInq(this,\'investigation\')">🔍 تحقيق</button>';
      else acts+='<span class="badge medium">⏳ بانتظار القرار</span>';
    }else acts+='<span class="badge '+(e.inq.status==='investigation'?'high':'done')+'">'+(INQ_AR[e.inq.status]||'')+'</span>';
  }
  if(S.level==='full'&&(e.actorId||e.targetId)&&e.actorId!==S.meId){
    if(e.data&&e.data.warned)acts+='<span class="badge done">✅ انرسل إنذار</span>';
    acts+='<button class="btn sm gray" data-id="'+e._id+'" onclick="warnOpen(this.dataset.id)">⚠️ إرسال إنذار</button>';
  }
  if(e.rule==='new_account'&&e.targetId){
    if(e.data&&e.data.susBy)acts+='<span class="badge medium">🕵️ رفع تقرير: '+esc(e.data.susBy)+'</span>';
    acts+='<button class="btn sm danger" data-id="'+e._id+'" onclick="susOpen(this)">🚨 إرسال تقرير عضو مشبوه فيه</button>';
  }
  var imgs=(e.data&&e.data.images&&e.data.images.length)?'<div class="imgrow">'+e.data.images.map(function(im){return '<img src="/api/images/'+im.id+'" alt="" loading="lazy" onclick="showImg(\''+im.id+'\')">';}).join('')+'</div>':'';
  return '<div class="'+cls+'" data-id="'+e._id+'"><div class="log-body"><div class="log-title">'+badge+'<span>'+esc(e.title)+'</span>'+(e.count>1&&sus?'<span class="badge low">×'+e.count+'</span>':'')+'</div>'
    +(e.details?'<div class="log-det">'+esc(e.details)+'</div>':'')+imgs+'<div class="log-meta">'+meta+'</div></div><div class="log-act">'+acts+'</div></div>';
}
/* ── سحب العملية لليمين = حذف نهائي (لقائد الأمن السيبراني فقط) ── */
function swipeInit(box){
  var st=null;
  function reset(it){it.style.transition='transform .18s,opacity .18s';it.style.transform='';it.style.opacity='';it.style.userSelect='';}
  box.addEventListener('pointerdown',function(ev){
    if(!S.logDel||ev.button>0)return;
    if(ev.target.closest('input,select,textarea,a'))return;
    var it=ev.target.closest('.log-item[data-id]');if(!it)return;
    st={it:it,x:ev.clientX,y:ev.clientY,dx:0,on:false,id:ev.pointerId};
  });
  box.addEventListener('pointermove',function(ev){
    if(!st||ev.pointerId!==st.id)return;
    var dx=ev.clientX-st.x,dy=ev.clientY-st.y;
    if(!st.on){
      if(Math.abs(dy)>14&&Math.abs(dy)>Math.abs(dx)){st=null;return;}
      if(dx>14&&dx>Math.abs(dy)*1.5){st.on=true;st.it.style.transition='none';st.it.style.userSelect='none';try{box.setPointerCapture(ev.pointerId);}catch(e){}}
      else return;
    }
    st.dx=Math.max(0,dx);
    st.it.style.transform='translateX('+st.dx+'px)';
    st.it.style.opacity=String(Math.max(0.25,1-st.dx/320));
  });
  function finish(ev,cancel){
    if(!st||ev.pointerId!==st.id)return;
    var s=st;st=null;
    if(!s.on)return;
    S.swiped=Date.now();
    try{box.releasePointerCapture(ev.pointerId);}catch(e){}
    if(!cancel&&s.dx>=110)swipeDelete(s.it);else reset(s.it);
  }
  box.addEventListener('pointerup',function(ev){finish(ev,false);});
  box.addEventListener('pointercancel',function(ev){finish(ev,true);});
}
async function swipeDelete(it){
  var id=it.getAttribute('data-id');
  it.style.transition='transform .2s,opacity .2s';it.style.transform='translateX(110%)';it.style.opacity='0';
  try{
    await api('/api/events/'+id,{method:'DELETE'});
    S.events=(S.events||[]).filter(function(x){return x._id!==id;});
    setTimeout(function(){if(it.parentNode)it.parentNode.removeChild(it);},200);
  }catch(e){
    it.style.transform='';it.style.opacity='';toast(e.message);
  }
}
function showImg(id){modal('<div class="center"><img src="/api/images/'+id+'" alt="" style="max-width:100%;max-height:75vh;border-radius:10px"></div><div style="margin-top:14px" class="center"><button class="btn gray" onclick="closeModal()">إغلاق</button></div>');}
var INQ_AR={sent:'أُرسل — بانتظار الرد',replied:'رد العضو',covenant:'تم التعاهد',investigation:'تحويل للتحقيق'};
async function sendInq(b){
  var ev=S.events.find(function(x){return x._id===b.dataset.id;});if(!ev)return;
  if(!(await ask('راح يوصل '+(ev.actorTag||'العضو')+' رسالة خاصة من البوت يسأله ليش أعطى الرتبة، ولازم يكتب السبب.\n\nنرسل؟')))return;
  b.disabled=true;
  try{await api('/api/events/'+ev._id+'/inquire',{method:'POST'});toast('انرسلت الرسالة للعضو');loadEvents();}catch(e){toast(e.message);b.disabled=false;}
}
async function decideInq(b,d){
  var all=b.parentNode.querySelectorAll('button');
  if(!(await ask(d==='covenant'?'راح توصل العضو رسالة: تم تعاهد الأمن السيبراني. تأكيد؟':'راح توصل العضو رسالة: سيتم استدعاؤك للتحقيق. تأكيد؟')))return;
  all.forEach(function(x){x.disabled=true;});
  try{await api('/api/inquiries/'+b.dataset.id+'/decide',{method:'POST',body:JSON.stringify({decision:d})});toast('انرسل القرار للعضو');loadEvents();}catch(e){toast(e.message);all.forEach(function(x){x.disabled=false;});}
}
async function doRemedy(id,b){
  var ev=S.events.find(function(x){return x._id===id;});
  if(!(await ask('تنفيذ الإجراء: '+ev.remedy.label+'\n\n'+ev.title)))return;
  b.disabled=true;
  try{var j=await api('/api/events/'+id+'/remedy',{method:'POST'});toast(j.msg||'تم');loadEvents();}catch(e){toast(e.message);b.disabled=false;}
}
async function doResolve(id,b){
  b.disabled=true;
  try{await api('/api/events/'+id+'/resolve',{method:'POST'});toast('تم حل العملية');loadEvents();}catch(e){toast(e.message);b.disabled=false;}
}
async function showMsgs(id){
  try{
    var j=await api('/api/events/'+id+'/messages');
    var html='<h3>🗑️ '+esc(j.title||'الرسائل المحذوفة')+'</h3>'+(j.channel?'<p class="muted center" style="margin-bottom:10px">الروم: #'+esc(j.channel)+(j.probot?' — عبر ProBot':'')+'</p>':'');
    html+=j.messages.length?j.messages.map(function(m){
      var mi=(m.images&&m.images.length)?'<div class="imgrow">'+m.images.map(function(im){return '<img src="/api/images/'+im.id+'" alt="" loading="lazy" onclick="showImg(\''+im.id+'\')">';}).join('')+'</div>':'';
      return '<div class="msg"><b>'+esc(m.authorTag)+'</b> <span class="muted" style="font-size:11px">'+(m.at?fmt(m.at):'')+'</span><br>'+(m.content?esc(m.content):'<span class="muted">(بدون نص)</span>')+(m.att?' <span class="chip safe">📎 '+m.att+' مرفق</span>':'')+mi+'</div>';
    }).join(''):'<p class="center muted">الرسائل ما انحفظت (كانت قبل تشغيل البوت)</p>';
    html+='<div style="margin-top:14px"><button class="btn gray" onclick="closeModal()">إغلاق</button></div>';
    modal(html);
  }catch(e){toast(e.message);}
}

/* ══ نسخ ══ */
function copyText(t,msg){
  function ok(){toast(msg||'تم النسخ');}
  function fb(){try{var a=document.createElement('textarea');a.value=t;a.style.cssText='position:fixed;opacity:0;top:0;left:0';document.body.appendChild(a);a.focus();a.select();document.execCommand('copy');a.remove();ok();}catch(e){toast('ما قدرت أنسخ');}}
  if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(t).then(ok,fb);}else fb();
}
function copyBtn(b){copyText(b.getAttribute('data-copy'),b.getAttribute('data-msg'));}
function cpb(val,msg,lbl){return val?' <button class="btn sm gray" style="padding:2px 9px;font-size:11px;margin-inline-start:4px" data-copy="'+esc(val)+'" data-msg="'+esc(msg)+'" onclick="copyBtn(this)">📋 '+lbl+'</button>':'';}

/* ══ فورم تفاصيل العملية (يطلع لما تضغط على أي عملية بأي مكان بالموقع) ══ */
function evBackBtn(){return S.evBack?'<button class="btn" onclick="evBack()">⬅️ رجوع</button>':'';}
function evBack(){
  var b=S.evBack;S.evBack=null;S.evId=null;
  if(!b){closeModal();return;}
  modal(b.html);
  var mm=$('ov')&&$('ov').querySelector('.modal'),sc=mm&&mm.querySelector('div[style*="overflow-y:auto"]');
  if(sc)sc.scrollTop=b.st;
}
async function openEv(id){
  var ov=$('ov'),mm=ov?ov.querySelector('.modal'):null;
  if(mm&&!$('evinfo')){var sc=mm.querySelector('div[style*="overflow-y:auto"]');S.evBack={html:mm.innerHTML,st:sc?sc.scrollTop:0};}
  else if(!mm)S.evBack=null;
  S.evId=id;S.evj=null;S.evp=null;
  modal('<div id="evinfo" style="max-height:70vh;overflow-y:auto"><h3>📋 تفاصيل العملية</h3><div class="card center muted">جاري التحميل...</div></div><div class="row" style="justify-content:flex-start;margin-top:14px">'+evBackBtn()+'<button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
  try{
    var j=await api('/api/events/'+id+'/info');
    if(S.evId!==id||!$('evinfo'))return;
    S.evj=j.event;drawEv();
    var ids=[];if(j.event.actorId)ids.push(j.event.actorId);if(j.event.targetId&&ids.indexOf(j.event.targetId)<0)ids.push(j.event.targetId);
    if(ids.length){
      try{var r=await api('/api/people/lookup?ids='+ids.join(','));S.evp={ok:r.ok,people:r.people||{}};}
      catch(x){S.evp={ok:false,people:{}};}
      if(S.evId!==id||!$('evinfo'))return;
      drawEv();
    }
  }catch(e){if(S.evId===id&&$('evinfo'))$('evinfo').innerHTML='<h3>📋 تفاصيل العملية</h3><div class="card center muted">'+esc(e.message)+'</div>';}
}
function personHtml(label,id,tag,p,state){
  if(!id&&!tag)return '<div class="card" style="margin:8px 0;padding:12px"><div class="muted" style="font-size:12px;margin-bottom:4px">'+label+'</div><span class="muted">غير معروف (ما انسجّل مين سوّاها)</span></div>';
  var h='<div class="card" style="margin:8px 0;padding:12px"><div class="muted" style="font-size:12px;margin-bottom:6px">'+label+'</div><div class="mlist" style="border:none;padding:0;align-items:flex-start">';
  if(p&&p.avatar)h+='<img src="'+esc(p.avatar)+'" alt="">';
  h+='<div style="flex:1;min-width:0">';
  if(p){
    h+='<b>'+esc(p.server||p.global||p.username||tag||id)+'</b>'+(p.bot?' <span class="badge low">بوت</span>':'');
    h+='<div class="log-meta">🏷️ اسمه في السيرفر: '+esc(p.server||'-')+'</div>';
    h+='<div class="log-meta">👤 اسم البروفايل: '+esc(p.global||'-')+'</div>';
    h+='<div class="log-meta">🔖 اليوزر: @'+esc(p.username||'-')+cpb(p.username,'تم نسخ اليوزر','نسخ اليوزر')+'</div>';
  }else{
    h+='<b>'+esc(tag||id)+'</b>';
    var m=state==='wait'?'⏳ جاري جلب اسمه في السيرفر ويوزره...':state==='off'?'⚠️ تعذّر جلب اسمه ويوزره من السيرفر (البوت غير متصل) — المعروض هو المسجّل بالعملية':state==='gone'?'⚠️ ما لقيته بقائمة السيرفر الحالية (ممكن خرج أو مو عضو) — المعروض هو المسجّل بالعملية':'';
    if(m)h+='<div class="log-meta">'+m+'</div>';
  }
  if(id)h+='<div class="log-meta">🆔 '+esc(id)+cpb(id,'تم نسخ الآيدي','نسخ الآيدي')+'</div>';
  return h+'</div></div></div>';
}
function drawEv(){
  var e=S.evj,box=$('evinfo');if(!e||!box)return;
  var sus=e.kind==='suspicious',sevAr={high:'خطير',medium:'متوسط',low:'منخفض'};
  var st=S.evp;
  function stOf(id){return !st?'wait':!st.ok?'off':(st.people[id]?'ok':'gone');}
  function pOf(id){return (id&&st&&st.ok)?(st.people[id]||null):null;}
  var tm=new Date(e.createdAt);
  var timeStr='';try{timeStr=tm.toLocaleTimeString('ar-SA-u-nu-latn',{timeZone:'Asia/Riyadh',hour12:true,hour:'numeric',minute:'2-digit',second:'2-digit'});}catch(x){timeStr=tm.toLocaleTimeString();}
  var head='<div class="card" style="margin:8px 0;padding:12px"><div class="log-title"><span>'+esc(e.title)+'</span>'
    +(sus?'<span class="badge '+(e.severity==='high'?'high':'medium')+'">⚠️ '+esc(RULE_AR[e.rule]||'مشبوهة')+' — '+(sevAr[e.severity]||esc(e.severity))+'</span>':'')
    +(sus?(e.resolved?'<span class="badge done">✅ محلولة</span>':'<span class="badge medium">⏳ غير محلولة</span>'):'')
    +(e.count>1&&sus?'<span class="badge low">×'+e.count+'</span>':'')+'</div>'
    +'<div class="log-meta">🗂️ '+esc(CAT_AR[e.cat]||e.cat||'أخرى')+(e.probot?' • 🧹 ProBot':'')+(e.catchup?' • 🔄 مسترجعة':'')+(e.channel?' • 💬 #'+esc(e.channel):'')+'</div>'
    +(sus&&e.resolved?'<div class="log-meta">✔️ حلّها: '+esc(e.resolvedBy||'-')+(e.resolvedAt?' — '+fmt(e.resolvedAt):'')+'</div>':'')+'</div>';
  var actor=personHtml('👤 من الي سوّاها',e.actorId,e.actorTag,pOf(e.actorId),stOf(e.actorId));
  var target=(e.targetId||e.targetTag)?personHtml('🎯 على مين',e.targetId,e.targetTag,pOf(e.targetId),e.targetId?stOf(e.targetId):'none'):'';
  var when='<div class="card" style="margin:8px 0;padding:6px 12px">'
    +'<div class="prow"><span class="muted">📅 التاريخ</span><b>'+esc(dayFull(dayKeyClient(e.createdAt)))+'</b></div>'
    +'<div class="prow" style="border:none"><span class="muted">🕒 الوقت</span><span><b>'+esc(timeStr)+'</b> <span class="muted" style="font-size:11px">('+ago(e.createdAt)+')</span></span></div></div>';
  var det=e.details?'<div class="card" style="margin:8px 0;padding:12px"><div class="muted" style="font-size:12px;margin-bottom:4px">📝 التفاصيل</div><div class="log-det">'+esc(e.details)+'</div></div>':'';
  var imgs=(e.images&&e.images.length)?'<div class="imgrow">'+e.images.map(function(im){return '<img src="/api/images/'+im.id+'" alt="" loading="lazy" onclick="showImg(\''+im.id+'\')">';}).join('')+'</div>':'';
  var msgs=e.hasMsgs?'<div style="margin-top:8px"><button class="btn sm gray" onclick="showMsgs(\''+e._id+'\')">📄 عرض الرسائل</button></div>':'';
  var recb=(e.prof&&e.recSid)?'<div class="row" style="margin-top:8px;gap:6px"><button class="btn danger" onclick="vrOpen(\''+e.recSid+'\','+e.prof.at+')">🎧 مقطع السب (5 د قبل + 5 د بعد)</button><button class="btn gray" onclick="vrOpen(\''+e.recSid+'\')">📼 التسجيل كامل</button></div>':(e.recRoom)?(e.recSid?'<div style="margin-top:8px"><button class="btn" onclick="vrOpen(\''+e.recSid+'\')">🎬 تسجيل توضيحي + صوت وصورة</button></div>':'<div class="log-meta">⚠️ ما فيه تسجيل لهذي العملية</div>'):'';
  var ab='';
  if(sus){
    if(S.level==='full'){
      var bs='';
      if(e.remedyLabel)bs+='<button class="btn sm danger" onclick="evRemedy(\''+e._id+'\',this)">'+esc(e.remedyLabel)+'</button>';
      if(!e.resolved)bs+='<button class="btn sm ok" onclick="evResolve(\''+e._id+'\',this)">✅ حل العملية</button>';
      if(bs)ab='<div class="row" style="justify-content:flex-start;gap:8px;margin-top:12px;flex-wrap:wrap">'+bs+'</div>';
    }else if(!e.resolved)ab='<div class="row" style="justify-content:flex-start;margin-top:12px"><button class="btn sm" onclick="notifyLead(\''+e._id+'\',this)">🔔 إشعار القيادة</button></div>';
  }
  box.innerHTML='<h3>📋 تفاصيل العملية</h3>'+head+actor+target+when+det+imgs+msgs+recb+ab;
}

/* ══ تفاصيل العمليات المشبوهة (يوم / أسبوع) ══ */
var WD_AR=['الأحد','الاثنين','الثلاثاء','الأربعاء','الخميس','الجمعة','السبت'];
var WK_AR=['الأول','الثاني','الثالث','الرابع','الخامس','السادس','السابع','الثامن','التاسع','العاشر'];
function weekName(n){return 'الأسبوع '+(WK_AR[n-1]||n);}
function dayLabel(k){try{return new Date(k+'T12:00:00Z').toLocaleDateString('ar-SA-u-ca-gregory-nu-latn',{timeZone:'UTC',day:'numeric',month:'long',year:'numeric'});}catch(e){return k;}}
function dayFull(k){return WD_AR[new Date(k+'T12:00:00Z').getUTCDay()]+' — '+dayLabel(k);}
function prevDay(k){return new Date(new Date(k+'T12:00:00Z').getTime()-864e5).toISOString().slice(0,10);}
function ppl(n){return n===1?'شخص واحد':n===2?'شخصين':n<=10?n+' أشخاص':n+' شخص';}
function memberBadge(mc,from,single){
  if(mc.end==null)return '<span class="muted">👥 عدد الأعضاء: غير مسجّل لهذي الفترة</span>';
  var h='👥 الأعضاء: <b>'+mc.end+'</b> &nbsp;';
  if(mc.delta==null)return h+'<span class="muted">(ما فيه سجل سابق للمقارنة)</span>';
  var ref='';
  if(mc.baseKey)ref=' <span class="muted">عن '+((single&&mc.baseKey===prevDay(from))?WD_AR[new Date(mc.baseKey+'T12:00:00Z').getUTCDay()]:dayLabel(mc.baseKey))+'</span>';
  if(mc.delta>0)return h+'<span style="color:#4ade80;font-weight:bold">▲ زاد '+ppl(mc.delta)+'</span>'+ref;
  if(mc.delta<0)return h+'<span style="color:#f87171;font-weight:bold">▼ نقص '+ppl(-mc.delta)+'</span>'+ref;
  return h+'<span class="muted">＝ بدون تغيير</span>'+ref;
}
async function openRange(o){
  modal('<h3>'+esc(o.title)+'</h3><div class="card center muted">جاري التحميل...</div><div class="row" style="justify-content:flex-start;margin-top:14px"><button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
  try{
    var j=await api('/api/stats/range?from='+o.from+'&to='+o.to+(o.week?'&week='+o.week:''));
    S.rng={o:o,j:j,f:o.filter||'all'};drawRange();
  }catch(e){closeModal();toast(e.message);}
}
function setRngFilter(f){S.rng.f=f;drawRange();}
function openDay(k,fromWeek){openRange({from:k,to:k,title:dayFull(k),back:(fromWeek&&S.rng)?S.rng.o:null});}
function openToday(f){openRange({from:S.todayKey,to:S.todayKey,title:'اليوم — '+dayFull(S.todayKey),filter:f});}
function openWeek(n){
  var x=S.wk.weeks.find(function(w){return w.no===n;});
  openRange({from:x.start,to:x.complete?x.end:S.wk.today,title:weekName(n)+(x.complete?'':' (جاري)'),sub:'من '+dayLabel(x.start)+' إلى '+dayLabel(x.end),week:n});
}
function drawRange(){
  var r=S.rng,o=r.o,j=r.j,single=o.from===o.to;
  var tabs=[['all','🚨 المشبوهة',j.total],['unresolved','⏳ غير محلولة',j.unresolved],['resolved','✅ محلولة',j.resolved]].map(function(t){
    return '<button class="tab '+(r.f===t[0]?'active':'')+'" onclick="setRngFilter(\''+t[0]+'\')">'+t[1]+' ('+t[2]+')</button>';}).join('');
  var days='';
  if(!single&&j.days&&j.days.length){
    days='<div class="card" style="margin:10px 0"><h3 style="font-size:14px;margin-bottom:6px">📅 الأيام <span class="muted" style="font-size:11px;font-weight:400">(اضغط على يوم لتفاصيله)</span></h3>'+j.days.map(function(d){
      var dl=(d.delta==null||d.delta===0)?'':' <span style="color:'+(d.delta>0?'#4ade80':'#f87171')+'">('+(d.delta>0?'+':'')+d.delta+')</span>';
      return '<div class="prow" style="cursor:pointer" onclick="openDay(\''+d.d+'\',true)"><span><b>'+WD_AR[new Date(d.d+'T12:00:00Z').getUTCDay()]+'</b> <span class="muted" style="font-size:11px">'+dayLabel(d.d)+'</span></span>'
       +'<span style="text-align:left;white-space:nowrap">🚨 '+d.total+' • ⏳ '+d.unresolved+' • ✅ '+d.resolved+(d.members!=null?' • 👥 '+d.members+dl:'')+'</span></div>';
    }).join('')+'</div>';
  }
  var sevAr={high:'خطير',medium:'متوسط',low:'منخفض'};
  var list=j.ops.filter(function(e){return r.f==='all'||(r.f==='resolved'?e.resolved:!e.resolved);});
  var ops=list.map(function(e){
    return '<div class="card" onclick="openEv(\''+e.id+'\')" style="cursor:pointer;margin:8px 0;padding:12px"><div class="log-title"><span>'+esc(e.title)+'</span><span class="badge '+esc(e.severity)+'">'+(sevAr[e.severity]||esc(e.severity))+'</span>'
     +(e.resolved?'<span class="badge done">✅ محلولة</span>':'<span class="badge medium">⏳ غير محلولة</span>')+'</div>'
     +(e.details?'<div class="log-det">'+esc(e.details)+'</div>':'')
     +'<div class="log-meta">🕒 '+fmt(e.createdAt)+(RULE_AR[e.rule]?' &nbsp;•&nbsp; '+esc(RULE_AR[e.rule]):'')+(e.actor?' &nbsp;•&nbsp; 👤 '+esc(e.actor):'')+(e.target?' &nbsp;•&nbsp; 🎯 '+esc(e.target):'')+(e.resolved&&e.resolvedBy?' &nbsp;•&nbsp; ✔️ '+esc(e.resolvedBy):'')+'</div></div>';
  }).join('')||'<div class="card center muted">'+(j.archived?'تفاصيل العمليات انحذفت (الأحداث تنحفظ 60 يوم) — الأرقام فوق محفوظة':'ما فيه عمليات')+'</div>';
  modal('<h3>'+esc(o.title)+'</h3>'+(o.sub?'<p class="muted center" style="font-size:12px;margin-bottom:8px">'+esc(o.sub)+'</p>':'')
   +'<div style="max-height:68vh;overflow-y:auto">'
   +'<div class="card" style="margin:8px 0"><div>'+memberBadge(j.members,o.from,single)+'</div><div class="log-meta">🚪 دخول: '+j.joins+' &nbsp;•&nbsp; خروج/طرد/حظر: '+j.leaves+'</div></div>'
   +'<div class="tabs" style="margin-top:10px">'+tabs+'</div>'+days+ops
   +(j.truncated?'<p class="muted center" style="font-size:12px">معروض أحدث 500 عملية فقط</p>':'')+'</div>'
   +'<div class="row" style="justify-content:flex-start;margin-top:14px">'+(o.back?'<button class="btn" onclick="openRange(S.rng.o.back)">⬅️ رجوع</button>':'')+'<button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
}
function weeksHtml(w){
  var rows=w.weeks.slice().reverse().map(function(x){
    var tag=x.complete?'<span class="badge done">مكتمل</span>':'<span class="badge medium">جاري</span>';
    var mem=x.membersEnd!=null?(' • 👥 '+x.membersEnd+((x.delta!=null&&x.delta!==0)?' <span style="color:'+(x.delta>0?'#4ade80':'#f87171')+'">('+(x.delta>0?'+':'')+x.delta+')</span>':'')):'';
    return '<div class="prow" style="cursor:pointer" onclick="openWeek('+x.no+')"><span><b>'+weekName(x.no)+'</b> '+tag+'<div class="log-meta">من '+dayLabel(x.start)+' إلى '+dayLabel(x.end)+'</div></span>'
     +'<span style="text-align:left;white-space:nowrap">🚨 '+x.total+' • ⏳ '+x.unresolved+' • ✅ '+x.resolved+mem+'</span></div>';
  }).join('');
  return '<div class="card"><h3>🗓️ الأسابيع</h3><p class="muted" style="font-size:12px;margin-bottom:8px">كل أسبوع 7 أيام، وإذا خلص يتسجّل. اضغط على أسبوع لعرض عملياته.</p>'+rows+'</div>';
}

/* ══ نشاط بوت آخر 7 أيام ══ */
var CAT_AR={watch:'🔴 تحت المراقبة',join:'دخول',leave:'خروج',kick:'طرد',ban:'حظر',role:'الرتب',inquiry:'استفسارات الرتب',channel:'القنوات',voice:'الرومات الصوتية',message:'الرسائل',bot:'البوتات',webhook:'ويبهوكس',everyone:'منشن everyone',server:'إعدادات السيرفر',panel:'اللوحة',other:'أخرى'};
S.botNames={};
async function openBotAct(id){
  var nm=S.botNames[id]||'بوت';
  modal('<h3>🤖 نشاط '+esc(nm)+' — آخر 7 أيام</h3><div class="card center muted">جاري التحميل...</div><div class="row" style="justify-content:flex-start;margin-top:14px"><button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
  try{
    var j=await api('/api/bots/'+id+'/activity');
    S.ba={id:id,name:j.name||nm,j:j,f:'all',day:''};drawBotAct();
  }catch(e){closeModal();toast(e.message);}
}
function setBaFilter(f){S.ba.f=f;drawBotAct();}
function setBaDay(d){S.ba.day=(S.ba.day===d?'':d);drawBotAct();}
function drawBotAct(){
  var b=S.ba,j=b.j;
  var max=Math.max.apply(null,j.days.map(function(d){return d.total;}).concat([1]));
  var bars=j.days.map(function(d){
    var dt=new Date(d.d+'T12:00:00Z');
    return '<div class="bar" style="'+(b.day===d.d?'outline:2px solid #d4af37;border-radius:8px':'')+'" onclick="setBaDay(\''+d.d+'\')"><b>'+d.total+'</b><i style="height:'+Math.round(d.total/max*100)+'%'+(d.sus?';background:#ef4444':'')+'"></i>'+WD_AR[dt.getUTCDay()]+'</div>';
  }).join('');
  var tabs=[['all','📋 كل العمليات',j.total],['sus','⚠️ المشبوهة',j.sus]].map(function(t){
    return '<button class="tab '+(b.f===t[0]?'active':'')+'" onclick="setBaFilter(\''+t[0]+'\')">'+t[1]+' ('+t[2]+')</button>';}).join('');
  var cats=Object.keys(j.byCat).sort(function(a,c){return j.byCat[c]-j.byCat[a];}).map(function(k){
    return '<div class="prow"><span>'+esc(CAT_AR[k]||k)+'</span><b>'+j.byCat[k]+'</b></div>';}).join('');
  var sevAr={high:'خطير',medium:'متوسط',low:'منخفض'};
  var list=j.ops.filter(function(e){
    if(b.f==='sus'&&!e.sus)return false;
    if(b.day&&dayKeyClient(e.createdAt)!==b.day)return false;
    return true;
  });
  var ops=list.map(function(e){
    return '<div class="card" onclick="openEv(\''+e.id+'\')" style="cursor:pointer;margin:8px 0;padding:12px"><div class="log-title"><span>'+esc(e.title)+'</span>'
     +(e.sus?'<span class="badge '+esc(e.severity)+'">⚠️ '+(sevAr[e.severity]||esc(e.severity))+'</span>':'')
     +(e.sus?(e.resolved?'<span class="badge done">✅ محلولة</span>':'<span class="badge medium">⏳ غير محلولة</span>'):'')+'</div>'
     +(e.details?'<div class="log-det">'+esc(e.details)+'</div>':'')
     +'<div class="log-meta">🕒 '+fmt(e.createdAt)+' &nbsp;•&nbsp; '+esc(CAT_AR[e.cat]||e.cat||'')+(RULE_AR[e.rule]?' &nbsp;•&nbsp; '+esc(RULE_AR[e.rule]):'')+(e.target?' &nbsp;•&nbsp; 🎯 '+esc(e.target):'')+'</div></div>';
  }).join('')||'<div class="card center muted">ما فيه عمليات'+(b.day||b.f!=='all'?' بهذا الفلتر':' للبوت آخر 7 أيام')+'</div>';
  modal('<h3>🤖 نشاط '+esc(b.name)+' — آخر 7 أيام</h3>'
   +'<p class="muted center" style="font-size:12px;margin-bottom:8px">من '+dayLabel(j.from)+' إلى '+dayLabel(j.to)+'</p>'
   +'<div style="max-height:68vh;overflow-y:auto">'
   +'<div class="card" style="margin:8px 0"><h3 style="font-size:14px;margin-bottom:6px">📅 العمليات حسب اليوم <span class="muted" style="font-size:11px;font-weight:400">(اضغط على يوم للتصفية)</span></h3><div class="bars">'+bars+'</div></div>'
   +(cats?'<div class="card" style="margin:8px 0"><h3 style="font-size:14px;margin-bottom:6px">حسب النوع</h3>'+cats+'</div>':'')
   +'<div class="tabs" style="margin-top:10px">'+tabs+'</div>'+ops
   +(j.truncated?'<p class="muted center" style="font-size:12px">معروض أحدث العمليات فقط</p>':'')+'</div>'
   +'<div class="row" style="justify-content:flex-start;margin-top:14px"><button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
}
function dayKeyClient(t){return new Date(new Date(t).getTime()+3*3600e3).toISOString().slice(0,10);}

/* ══ الإحصائيات ══ */
async function pgStats(){
  $('main').innerHTML='<h2>📊 الإحصائيات</h2><div class="card center muted">جاري التحميل...</div>';
  try{
    var s=await api('/api/stats');if(S.page!=='stats')return;
    S.todayKey=s.days[s.days.length-1].d;
    var wkHtml='';try{var wj=await api('/api/stats/weeks');S.wk=wj;wkHtml=weeksHtml(wj);}catch(e){}
    var max=Math.max.apply(null,s.days.map(function(d){return d.n;}).concat([1]));
    var wd=['الأحد','الاثنين','الثلاثاء','الأربعاء','الخميس','الجمعة','السبت'];
    var bars=s.days.map(function(d){var dt=new Date(d.d+'T12:00:00Z');return '<div class="bar" onclick="openDay(\''+d.d+'\')"><b>'+d.n+'</b><i style="height:'+Math.round(d.n/max*100)+'%"></i>'+wd[dt.getUTCDay()]+'</div>';}).join('');
    var rules=Object.keys(s.byRule).sort(function(a,b){return s.byRule[b]-s.byRule[a];}).map(function(k){return '<div class="prow"><span>'+esc(RULE_AR[k]||k)+'</span><b>'+s.byRule[k]+'</b></div>';}).join('')||'<p class="muted center">ما فيه عمليات مشبوهة هذا الأسبوع 👌</p>';
    var on=s.bots.online.map(function(b){S.botNames[b.id]=b.name;return '<div class="prow" style="cursor:pointer" onclick="openBotAct(\''+b.id+'\')"><span><i class="st '+b.status+'"></i>'+esc(b.name)+'</span><span class="muted" style="font-size:12px">📊 نشاطه</span></div>';}).join('')||'<p class="muted center">لا أحد</p>';
    var off=s.bots.offline.map(function(b){S.botNames[b.id]=b.name;return '<div class="prow" style="cursor:pointer" onclick="openBotAct(\''+b.id+'\')"><span><i class="st offline"></i>'+esc(b.name)+'</span><span class="muted" style="font-size:12px">📊 نشاطه</span></div>';}).join('')||'<p class="muted center">لا أحد</p>';
    $('main').innerHTML='<h2>📊 الإحصائيات</h2>'
     +'<div class="grid4"><div class="stat red click" onclick="openToday(\'all\')"><div class="num">'+s.today.total+'</div><div class="lbl">عمليات مشبوهة اليوم</div><div class="lbl" style="font-size:11px">آخر 7 أيام: '+s.week+'</div></div>'
     +'<div class="stat amber click" onclick="openToday(\'unresolved\')"><div class="num">'+s.today.unresolved+'</div><div class="lbl">غير محلولة اليوم</div><div class="lbl" style="font-size:11px">آخر 7 أيام: '+s.unresolved+'</div></div>'
     +'<div class="stat green click" onclick="openToday(\'resolved\')"><div class="num">'+s.today.resolved+'</div><div class="lbl">محلولة اليوم</div><div class="lbl" style="font-size:11px">آخر 7 أيام: '+s.resolved+'</div></div>'
     +'<div class="stat"><div class="num">'+s.members+'</div><div class="lbl">أعضاء السيرفر</div></div></div>'
     +'<div class="card"><h3>العمليات المشبوهة خلال الأسبوع</h3><p class="muted" style="font-size:12px">اضغط على أي يوم لعرض عملياته وعدد الأعضاء فيه</p><div class="bars">'+bars+'</div></div>'+wkHtml
     +'<div class="card"><h3>حسب النوع</h3>'+rules+'</div>'
     +'<div class="grid3"><div class="stat"><div class="num">'+s.bots.total+'</div><div class="lbl">البوتات داخل السيرفر</div></div>'
     +'<div class="stat green"><div class="num">'+s.bots.online.length+'</div><div class="lbl">أونلاين الآن</div></div>'
     +'<div class="stat"><div class="num" style="color:#94a3b8">'+s.bots.offline.length+'</div><div class="lbl">أوفلاين الآن</div></div></div>'
     +(s.presence?'':'<div class="warn">⚠️ حالة البوتات غير دقيقة: فعّل <b>Presence Intent</b> من Discord Developer Portal → Bot ثم أعد تشغيل الخدمة.</div>')
     +'<div class="card"><h3>🟢 البوتات الأونلاين</h3>'+on+'</div><div class="card"><h3>⚫ البوتات الأوفلاين</h3>'+off+'</div>';
  }catch(e){toast(e.message);}
}

/* ══ البوتات ══ */
async function pgBots(){
  $('main').innerHTML='<h2>🤖 البوتات داخل السيرفر</h2><div class="card center muted">جاري التحميل...</div>';
  try{
    var j=await api('/api/bots');if(S.page!=='bots')return;
    var stAr={online:'أونلاين',idle:'خامل',dnd:'مشغول',offline:'أوفلاين',unknown:'غير معروف'};
    var html='<h2>🤖 البوتات داخل السيرفر ('+j.bots.length+')</h2>'+(j.presence?'':'<div class="warn">⚠️ فعّل Presence Intent لتظهر الحالة الحقيقية للبوتات.</div>');
    html+=j.bots.map(function(b){
      S.botNames[b.id]=b.name;
      return '<div class="card"><div class="bot"><img src="'+esc(b.avatar)+'" alt="" style="cursor:pointer" onclick="openBotAct(\''+b.id+'\')"><div style="flex:1;min-width:200px;cursor:pointer" onclick="openBotAct(\''+b.id+'\')">'
       +'<div class="log-title">'+esc(b.name)+' <span class="badge low"><i class="st '+b.status+'"></i>'+stAr[b.status]+'</span></div>'
       +'<div class="log-det">🧩 '+esc(b.desc)+'</div>'
       +(b.dang.length?'<div style="margin-top:6px">'+b.dang.map(function(d){return '<span class="chip '+d.level+'">'+esc(d.ar)+'</span>';}).join('')+'</div>':'')
       +(b.activity.length?'<div class="log-meta">⚙️ نشاطه آخر 24 ساعة: '+esc(b.activity.slice(0,4).join(' • '))+'</div>':'<div class="log-meta">⚙️ لا يوجد نشاط مسجّل آخر 24 ساعة</div>')
       +'<div class="log-meta">📥 دخل: '+(b.joinedAt?fmt(b.joinedAt):'-')+(b.addedBy?' • أضافه: '+esc(b.addedBy):'')+'</div></div>'
       +'<div style="display:flex;flex-direction:column;gap:6px"><button class="btn sm" onclick="openBotAct(\''+b.id+'\')">📊 نشاطه 7 أيام</button>'
       +(S.level==='full'?'<button class="btn sm danger" onclick="kickBot(\''+b.id+'\',\''+esc(b.name).replace(/'/g,'')+'\')">👢 طرد</button>':'')+'</div></div></div>';
    }).join('')||'<div class="card center muted">ما فيه بوتات</div>';
    $('main').innerHTML=html;
  }catch(e){toast(e.message);}
}
async function kickBot(id,name){
  if(!(await ask('متأكد تبي تطرد البوت '+name+'؟')))return;
  try{await api('/api/bots/'+id+'/kick',{method:'POST'});toast('تم طرد البوت');pgBots();}catch(e){toast(e.message);}
}

/* ══ باندات الأعضاء ══ */
function bnSince(t){var s=Math.floor((Date.now()-t)/1000);if(s<60)return 'أقل من دقيقة';var m=Math.floor(s/60);if(m<60)return m+' دقيقة';var h=Math.floor(m/60);if(h<48)return h+' ساعة';var d=Math.floor(h/24);if(d<60)return d+' يوم';var mo=Math.floor(d/30);if(mo<24)return mo+' شهر';return Math.floor(d/365)+' سنة';}
function bnDurAr(ms){var m=Math.round(ms/60000);if(m<60)return m+' دقيقة';var h=Math.round(m/60);if(h<48)return h+' ساعة';var d=Math.round(h/24);if(d<60)return d+' يوم';return Math.round(d/30)+' شهر';}
function bnDur(x){
  if(x.durMs){
    var end=x.bannedAt?x.bannedAt+x.durMs:null;
    return 'مؤقت: '+bnDurAr(x.durMs)+(end&&end<Date.now()?' (انتهت المدة وهو لسا محظور)':'');
  }
  return 'دائم';
}
function bnWho(x){
  if(x.probot)return '🤖 ProBot'+(x.invTag?' ← '+x.invTag:'');
  if(x.execTag)return '👤 '+x.execTag;
  return '❔ غير معروف';
}
function bnWhoBox(tag,av){return '<span class="bn-who">'+(av?'<img src="'+esc(av)+'" alt="">':'')+esc(tag)+'</span>';}
async function pgBans(force){
  if(!S.bn)S.bn={list:[],q:'',f:'all',at:0};
  $('main').innerHTML='<h2>🔨 باندات الأعضاء</h2><div class="card center muted">جاري التحميل... (أول مرة ممكن ياخذ كم ثانية)</div>';
  try{
    var j=await api('/api/bans'+(force===true?'?refresh=1':''));if(S.page!=='bans')return;
    S.bn.list=j.bans;S.bn.at=j.at;drawBans();
  }catch(e){toast(e.message);}
}
function setBnFilter(f){S.bn.f=f;drawBans();}
function drawBans(){
  var b=S.bn,c={all:b.list.length,pb:0,direct:0,old:0};
  b.list.forEach(function(x){if(x.probot)c.pb++;else if(x.execTag)c.direct++;if(x.src==='old')c.old++;});
  var tabs=[['all','📋 الكل',c.all],['pb','🤖 عبر ProBot',c.pb],['direct','👤 مباشر',c.direct],['old','📜 قديم بدون تفاصيل',c.old]].map(function(t){
    return '<button class="tab '+(b.f===t[0]?'active':'')+'" onclick="setBnFilter(\''+t[0]+'\')">'+t[1]+' ('+t[2]+')</button>';}).join('');
  $('main').innerHTML='<div class="row"><h2>🔨 باندات الأعضاء ('+c.all+')</h2><button class="btn sm gray" onclick="pgBans(true)">🔄 تحديث</button></div>'
   +'<div class="muted" style="font-size:12px;margin:-4px 0 10px">👆 اضغط على أي بطاقة لعرض التفاصيل كاملة (من حظره، السبب، التاريخ) • آخر تحديث: '+fmt(b.at)+'</div>'
   +'<div class="card" style="padding:12px"><input id="bn-q" placeholder="🔍 ابحث بالاسم أو الآيدي أو السبب أو اسم اللي حظره" value="'+esc(b.q)+'" oninput="S.bn.q=this.value;bnList()"></div>'
   +'<div class="tabs">'+tabs+'</div><div id="bn-list"></div>';
  bnList();
}
function bnList(){
  var b=S.bn,q=(b.q||'').trim().toLowerCase();
  var arr=b.list.filter(function(x){
    if(b.f==='pb'&&!x.probot)return false;
    if(b.f==='direct'&&!(x.execTag&&!x.probot))return false;
    if(b.f==='old'&&x.src!=='old')return false;
    if(!q)return true;
    return [x.tag,x.name,x.id,x.reason,x.execTag,x.invTag].join(' ').toLowerCase().indexOf(q)>=0;
  });
  var shown=arr.slice(0,150);
  $('bn-list').innerHTML=(shown.length?'<div class="bn-grid">'+shown.map(bnCard).join('')+'</div>':'<div class="card center muted">'+(b.list.length?'ما فيه نتائج':'ما فيه أحد محظور 🎉')+'</div>')
   +(arr.length>shown.length?'<div class="card center muted" style="margin-top:12px">عرض أول 150 من '+arr.length+' — استخدم البحث لتضييق النتائج</div>':'');
}
function bnCard(x){
  return '<div class="card bn-card" onclick="bnOpen(\''+x.id+'\')"><img src="'+esc(x.avatar)+'" alt="" loading="lazy">'
   +'<div style="flex:1;min-width:0"><div class="log-title">'+esc(x.tag)+(x.name&&x.name!==x.tag?' <span class="muted" style="font-size:12px;font-weight:400">'+esc(x.name)+'</span>':'')+'</div>'
   +'<div class="bn-rs">'+(x.reason?esc(x.reason):'<span class="muted">بدون سبب</span>')+'</div>'
   +'<div><span class="chip '+(x.probot?'high':'safe')+'">'+esc(bnWho(x))+'</span><span class="chip safe">⏳ '+esc(bnDur(x))+'</span>'
   +(x.bannedAt?'<span class="chip safe">🕒 '+ago(x.bannedAt)+'</span>':'<span class="chip safe">🕒 تاريخ غير معروف</span>')+'</div></div></div>';
}
function bnOpen(id){
  var x=S.bn.list.filter(function(y){return y.id===id;})[0];if(!x)return;
  var row=function(k,v){return '<div class="bn-row"><span>'+k+'</span><b>'+v+'</b></div>';};
  var who;
  if(x.probot){
    who=bnWhoBox('ProBot',null);
  }else if(x.execTag){who=bnWhoBox(x.execTag,x.execAvatar);}
  else who='<span class="muted">غير متوفر</span>';
  var h='<div style="max-height:72vh;overflow-y:auto"><h3>🔨 تفاصيل الباند</h3>'
   +'<div class="bn-hero"><img src="'+esc(x.avatar)+'" alt=""><div style="min-width:0"><div class="log-title" style="margin:0">'+esc(x.tag)+'</div>'
   +(x.name&&x.name!==x.tag?'<div class="muted" style="font-size:12px">'+esc(x.name)+'</div>':'')
   +'<div class="log-meta" style="margin-top:4px">🆔 '+esc(x.id)+cpb(x.id,'تم نسخ الآيدي','نسخ')+'</div></div></div>'
   +'<div class="muted" style="font-size:12px">📝 سبب الباند</div><div class="bn-reason">'+(x.reason?esc(x.reason):'<span class="muted">بدون سبب</span>')+'</div>'
   +row('🔨 اللي نفّذ الباند',who);
  if(x.probot){
    h+=row('👤 اللي كتب الأمر',x.invTag?bnWhoBox(x.invTag,x.invAvatar)+(x.invHow?' <span class="muted" style="font-size:11px;font-weight:400">('+esc(x.invHow)+')</span>':''):'<span class="muted">غير معروف</span>');
    if(!x.invTag)h+='<div class="log-meta" style="margin:6px 0">ℹ️ ديسكورد ما يسجّل مين كتب أمر ProBot، والبوت يعرفه من رسالة الأمر أو رد ProBot لحظة التنفيذ. الباندات القديمة قبل تشغيل هالميزة ما ينعرف منفّذها.</div>';
  }
  h+=row('📅 تاريخ الباند',x.bannedAt?fmt(x.bannedAt):'<span class="muted">غير معروف (باند قديم)</span>')
   +row('⏱️ نوع المدة',esc(bnDur(x)))
   +row('⌛ صار له',x.bannedAt?esc(bnSince(x.bannedAt)):'<span class="muted">غير معروف</span>')
   +row('🗓️ عمر الحساب',x.acctAt?fmt(x.acctAt)+' <span class="muted" style="font-size:11px;font-weight:400">('+esc(bnSince(x.acctAt))+')</span>':'-')
   +row('📚 المصدر',x.src==='live'?'سُجّل مباشرة وقت الباند':x.src==='audit'?'من سجل التدقيق':'باند قديم — ما له تفاصيل')
   +'<div style="margin-top:14px"><div class="muted" style="font-size:12px;margin-bottom:6px">📜 سجل هذا العضو (حظر / فك حظر)</div><div id="bn-hist" class="muted" style="font-size:13px">جاري التحميل...</div></div></div>'
   +'<div class="row" style="justify-content:flex-start;margin-top:14px"><button class="btn gray" onclick="closeModal()">إغلاق</button></div>';
  modal(h);
  api('/api/bans/'+id+'/history').then(function(j){
    var el=$('bn-hist');if(!el)return;
    el.innerHTML=j.events.length?j.events.map(function(e){
      return '<div class="mlist" style="align-items:flex-start;flex-direction:column;gap:2px"><div><b>'+(e.act==='unban'?'✅ ':'🔨 ')+esc(e.title)+'</b> <span class="muted" style="font-size:11px">'+fmt(e.at)+'</span></div>'
       +(e.actorTag?'<div class="log-meta" style="margin:0">بواسطة: '+esc(e.actorTag)+'</div>':'')
       +(e.details?'<div class="log-meta" style="margin:0;white-space:pre-wrap">'+esc(e.details)+'</div>':'')+'</div>';
    }).join(''):'ما فيه عمليات محفوظة (اللوق يحتفظ بآخر 60 يوم)';
  }).catch(function(){var el=$('bn-hist');if(el)el.textContent='تعذّر تحميل السجل';});
}

/* ══ صلاحيات السيرفر ══ */
async function pgPerms(){
  if(!S.meta)S.meta=await api('/api/perms/meta');
  var t=S.permsTab;
  $('main').innerHTML='<h2>🔐 صلاحيات السيرفر</h2>'
   +'<div class="tabs"><button class="tab '+(t==='roles'?'active':'')+'" onclick="S.permsTab=\'roles\';S.permsQ=\'\';pgPerms()">👥 قسم الرتب</button>'
   +'<button class="tab '+(t==='channels'?'active':'')+'" onclick="S.permsTab=\'channels\';S.permsQ=\'\';pgPerms()">💬 قسم الشاتات</button>'
   +'<button class="tab '+(t==='members'?'active':'')+'" onclick="S.permsTab=\'members\';S.permsQ=\'\';pgPerms()">👤 قسم الأعضاء</button></div>'
   +(t==='members'?'':'<div class="tabs"><button class="tab '+(S.permsView==='danger'?'active':'')+'" onclick="S.permsView=\'danger\';pgPerms()">⚠️ الخطرة فقط</button>'
   +'<button class="tab '+(S.permsView==='all'?'active':'')+'" onclick="S.permsView=\'all\';pgPerms()">📋 الكل</button>'
   +((t==='channels'&&S.level==='full')?'<button id="chEditBtn" class="tab'+(S.chEdit?' active':'')+'" style="margin-inline-start:auto" onclick="toggleChEdit()">'+(S.chEdit?'✅ إنهاء التعديل':'✏️ تعديل')+'</button>':'')+'</div>')
   +((t==='channels'&&S.level==='full')?'<button class="btn" style="width:100%;margin-bottom:12px" onclick="catOpen()">🗂️ تعديل الكاتجوريات</button>':'')
   +'<input id="pq" placeholder="'+(t==='roles'?'🔎 ابحث عن رتبة':t==='channels'?'🔎 ابحث عن شات':'🔎 ابحث بيوزر، اسم البروفايل، اسم السيرفر، أو الآيدي')+'" value="'+esc(S.permsQ)+'" style="margin-bottom:14px"><div id="pbox"><div class="card center muted">جاري التحميل...</div></div>';
  $('pq').oninput=function(){S.permsQ=this.value;if(S.permsTab==='roles')drawRoles(true);else if(S.permsTab==='channels')drawChannels(true);else drawMembers(true);};
  try{ if(t==='roles')await drawRoles();else if(t==='channels')await drawChannels();else await drawMembers(); }catch(e){toast(e.message);}
}
function pn(m){return esc(m.ar)+(m.en?' <span class="en">('+esc(m.en)+')</span>':'');}
function permChips(list,metaList){
  return list.map(function(k){var m=metaList.find(function(x){return x.k===k;})||{ar:k};return '<span class="chip '+(m.danger||'safe')+'">'+pn(m)+'</span>';}).join('');
}
async function drawRoles(nf){
  if(!nf){var j=await api('/api/perms/roles');S.roles=j.roles;}
  var q=(S.permsQ||'').trim().toLowerCase();
  var view=q?'all':S.permsView;
  var list=view==='danger'?S.roles.filter(function(r){return r.dang.length;}):S.roles;
  if(q)list=list.filter(function(r){return r.name.toLowerCase().indexOf(q)>-1;});
  var html=list.map(function(r){
    var shown=view==='danger'?r.dang:r.perms;
    return '<div class="card"><div class="row"><div><div class="log-title"><span><i class="dot" style="background:'+(r.color&&r.color!=='#000000'?r.color:'#64748b')+'"></i>'+esc(r.name)+'</span>'
     +(r.dang.length?'<span class="badge high">'+r.dang.length+' خطيرة</span>':'<span class="badge done">آمنة</span>')+'</div><div class="log-meta">👥 '+r.members+' عضو</div></div>'
     +'<div style="display:flex;gap:6px;flex-wrap:wrap"><button class="btn sm gray" onclick="roleMembers(\''+r.id+'\')">👥 عرض الأشخاص</button>'
     +'<button class="btn sm '+((r.editable&&S.level==='full')?'':'gray')+'" onclick="editRole(\''+r.id+'\')">'+((r.editable&&S.level==='full')?'✏️ عرض وتعديل':'👁️ عرض فقط')+'</button></div></div>'
     +'<div style="margin-top:8px">'+(shown.length?permChips(shown,S.meta.role):'<span class="muted" style="font-size:12px">لا صلاحيات</span>')+'</div></div>';
  }).join('')||(q?'<div class="card center muted">ما لقيت رتبة بهذا الاسم</div>':'<div class="card center muted">ما فيه رتب بصلاحيات خطيرة 👌</div>');
  if($('pbox'))$('pbox').innerHTML=html;
}
async function roleMembers(id){
  var r=S.roles.find(function(x){return x.id===id;});
  modal('<h3>👥 الأشخاص اللي معهم رتبة: '+esc(r.name)+'</h3><div class="card center muted">جاري التحميل...</div><div class="row" style="justify-content:flex-start;margin-top:14px"><button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
  try{
    var j=await api('/api/perms/roles/'+id+'/members');
    var all=j.members,SHOW=300;
    modal('<h3>👥 الأشخاص اللي معهم رتبة: '+esc(j.role.name)+' ('+j.total+')</h3>'
      +'<input id="rmq" placeholder="🔎 ابحث بيوزر، اسم البروفايل، اسم السيرفر، أو الآيدي" style="margin-bottom:10px">'
      +'<div id="rmcount" class="muted" style="font-size:12px;margin-bottom:6px"></div>'
      +'<div id="rmlist" style="max-height:55vh;overflow-y:auto"></div>'
      +'<div class="row" style="justify-content:flex-start;margin-top:14px"><button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
    function draw(){
      var q=($('rmq').value||'').trim().toLowerCase();
      var f=q?all.filter(function(m){return [m.username,m.global,m.nick,m.server,m.name,m.tag,m.id].some(function(v){return (v||'').toLowerCase().indexOf(q)>-1;});}):all;
      $('rmcount').textContent=q?('النتائج: '+f.length+' من '+all.length):(all.length>SHOW?'معروض أول '+SHOW+' من '+all.length+' — استخدم البحث للباقي':'');
      $('rmlist').innerHTML=f.slice(0,SHOW).map(function(m){
        return '<div class="mlist"><img src="'+esc(m.avatar)+'" alt=""><div style="flex:1;min-width:0"><b>'+esc(m.server)+'</b>'+(m.bot?' <span class="badge low">بوت</span>':'')
          +'<div class="log-meta">🏷️ اسمه في السيرفر: '+esc(m.server)+'</div>'
          +'<div class="log-meta">👤 اسم البروفايل: '+esc(m.global)+'</div>'
          +'<div class="log-meta">🔖 اليوزر: @'+esc(m.username)+cpb(m.username,'تم نسخ اليوزر','نسخ اليوزر')+'</div></div></div>';
      }).join('')||'<div class="card center muted">'+(q?'ما لقيت أحد بهذا الاسم':'ما فيه أحد معه هذي الرتبة')+'</div>';
    }
    $('rmq').oninput=draw;draw();$('rmq').focus();
  }catch(e){closeModal();toast(e.message);}
}
function editRole(id){
  var r=S.roles.find(function(x){return x.id===id;});
  var canEdit=r.editable&&S.level==='full';
  var rows=S.meta.role.map(function(p){
    return '<div class="prow '+(p.danger==='critical'?'crit':p.danger==='high'?'hi':'')+'"><span>'+(p.danger?'<span class="chip '+p.danger+'">'+(p.danger==='critical'?'خطيرة جداً':'خطيرة')+'</span>':'')+pn(p)+'</span>'
     +'<label class="sw"><input type="checkbox" data-k="'+p.k+'"'+(r.perms.indexOf(p.k)>-1?' checked':'')+(canEdit?'':' disabled')+'><span></span></label></div>';
  }).join('');
  modal('<h3>صلاحيات الرتبة: '+esc(r.name)+'</h3>'+(canEdit?'':(r.editable?'<div class="warn">ماعندك صلاحية التعديل — عرض فقط.</div>':'<div class="warn">هذي الرتبة أعلى من رتبة البوت (أو رتبة بوت) — للعرض فقط.</div>'))
   +'<div style="max-height:60vh;overflow-y:auto">'+rows+'</div><div class="row" style="justify-content:flex-start;margin-top:14px">'
   +(canEdit?'<button class="btn" id="rs">💾 حفظ</button>':'')+'<button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
  if(canEdit)$('rs').onclick=async function(){
    var perms=[].slice.call(document.querySelectorAll('.modal input[data-k]')).filter(function(i){return i.checked;}).map(function(i){return i.getAttribute('data-k');});
    if(perms.indexOf('Administrator')>-1&&r.perms.indexOf('Administrator')<0&&!(await ask('تفعيل صلاحية المدير (Administrator) يعطي الرتبة كل الصلاحيات. متأكد؟')))return;
    this.disabled=true;
    try{await api('/api/perms/roles/'+id,{method:'PUT',body:JSON.stringify({perms:perms})});toast('تم حفظ الصلاحيات');closeModal();drawRoles();}catch(e){toast(e.message);this.disabled=false;}
  };
}
async function drawMembers(nf){
  if(!nf){
    var j=await api('/api/perms/members');S.mem2=j.members;S.memTotal=j.total;S.memOk=j.presenceOk;
    var rj=await api('/api/perms/roles');S.roles=rj.roles;
  }
  var q=(S.permsQ||'').trim().toLowerCase(),SHOW=100;
  var f=q?S.mem2.filter(function(m){return [m.username,m.global,m.nick,m.server,m.tag,m.id].some(function(v){return (v||'').toLowerCase().indexOf(q)>-1;});}):S.mem2;
  var info='<div class="muted" style="font-size:12px;margin-bottom:8px">'+(q?('النتائج: '+f.length+' من '+S.mem2.length):('👤 '+S.memTotal+' عضو'+(f.length>SHOW?' — معروض أول '+SHOW+'، استخدم البحث للباقي':'')+' — 👆 اضغط على بطاقة العضو لعرض نشاطه'))+'</div>';
  var html=info+f.slice(0,SHOW).map(function(m){
    var set={};m.roles.forEach(function(x){set[x]=1;});
    var chips=S.roles.filter(function(r){return set[r.id];}).map(function(r){
      return '<span class="chip '+(r.dang.length?'high':'safe')+'"><i class="dot" style="background:'+(r.color&&r.color!=='#000000'?r.color:'#64748b')+'"></i>'+esc(r.name)+'</span>';
    }).join('')||'<span class="muted" style="font-size:12px">بدون رتب</span>';
    var canEdit=S.level==='full'&&m.editable;
    S.memMap=S.memMap||{};S.memMap[m.id]={tag:m.tag,avatar:m.avatar,name:m.server};
    var stx=(S.memOk&&m.status)?' &nbsp;•&nbsp; '+(ST_AR[m.status]||ST_AR.unknown):'';
    return '<div class="card" data-mid="'+esc(m.id)+'" style="cursor:pointer"><div class="bot"><img src="'+esc(m.avatar)+'" alt=""><div style="flex:1;min-width:200px">'
     +'<div class="log-title"><b>'+esc(m.server)+'</b>'+(m.bot?' <span class="badge low">بوت</span>':'')+'</div>'
     +'<div class="log-meta">🏷️ اسمه في السيرفر: '+esc(m.server)+' &nbsp;•&nbsp; 👤 البروفايل: '+esc(m.global)+' &nbsp;•&nbsp; 🔖 @'+esc(m.username)+cpb(m.username,'تم نسخ اليوزر','نسخ اليوزر')+stx+'</div>'
     +'<div style="margin-top:8px">'+chips+'</div></div>'
     +'<button class="btn sm '+(canEdit?'':'gray')+'" onclick="editMember(\''+m.id+'\')">'+(canEdit?'✏️ عرض وتعديل':'👁️ عرض فقط')+'</button></div></div>';
  }).join('')||'<div class="card center muted">'+(q?'ما لقيت أحد بهذا الاسم':'ما فيه أعضاء')+'</div>';
  if($('pbox')){
    $('pbox').innerHTML=html;
    $('pbox').onclick=function(ev){
      if(ev.target.closest('button,a'))return;
      if(window.getSelection&&String(window.getSelection()))return;
      var c=ev.target.closest('[data-mid]');if(c)openAct(c.getAttribute('data-mid'));
    };
  }
}
function editMember(id){
  var m=S.mem2.find(function(x){return x.id===id;});
  var canEdit=S.level==='full'&&m.editable;
  var has={};m.roles.forEach(function(x){has[x]=1;});
  var rows=S.roles.filter(function(r){return !r.everyone;}).map(function(r){
    var dis=!(canEdit&&r.editable);
    var why=r.managed?'🤖 رتبة بوت':(!r.editable?'🔒 أعلى من رتبة البوت':'');
    return '<div class="prow '+(r.dang.length?'hi':'')+'" style="'+(dis?'opacity:.45':'')+'" data-n="'+esc(r.name.toLowerCase())+'"><span><i class="dot" style="background:'+(r.color&&r.color!=='#000000'?r.color:'#64748b')+'"></i>'+esc(r.name)
     +(r.dang.length?' <span class="chip high">'+r.dang.length+' خطيرة</span>':'')+(why?' <span class="muted" style="font-size:11px">('+why+')</span>':'')+'</span>'
     +'<label class="sw"><input type="checkbox" data-r="'+r.id+'"'+(has[r.id]?' checked':'')+(dis?' disabled':'')+'><span></span></label></div>';
  }).join('');
  modal('<h3>رتب: '+esc(m.server)+' <span class="muted" style="font-size:12px">@'+esc(m.username)+'</span></h3>'
   +(canEdit?(S.roles.some(function(r){return r.editable&&!r.everyone;})?'':'<div class="warn">كل رتب السيرفر أعلى من رتبة البوت، فما يقدر يعدّلها. ارفع رتبة البوت فوقها من إعدادات السيرفر ← الرتب.</div>'):'<div class="warn">'+(S.level!=='full'?'ماعندك صلاحية التعديل — عرض فقط.':'رتبة هذا الشخص أعلى من رتبة البوت (أو مالك السيرفر) — للعرض فقط. ارفع رتبة البوت فوق رتبه من إعدادات السيرفر ← الرتب.')+'</div>')
   +'<input id="mrq" placeholder="🔎 ابحث عن رتبة" style="margin-bottom:8px">'
   +'<div style="max-height:55vh;overflow-y:auto">'+rows+'</div><div class="row" style="justify-content:flex-start;margin-top:14px">'
   +(canEdit?'<button class="btn" id="ms">💾 حفظ</button>':'')+'<button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
  $('mrq').oninput=function(){var q=this.value.trim().toLowerCase();document.querySelectorAll('.modal .prow[data-n]').forEach(function(r){r.style.display=(!q||r.getAttribute('data-n').indexOf(q)>-1)?'':'none';});};
  if(canEdit)$('ms').onclick=async function(){
    var add=[],remove=[];
    document.querySelectorAll('.modal input[data-r]').forEach(function(i){
      if(i.disabled)return;var rid=i.getAttribute('data-r');
      if(i.checked&&!has[rid])add.push(rid);
      if(!i.checked&&has[rid])remove.push(rid);
    });
    if(!add.length&&!remove.length){toast('ما غيّرت شي');return;}
    var danger=add.filter(function(rid){var r=S.roles.find(function(x){return x.id===rid;});return r&&r.dang.length;});
    if(danger.length&&!(await ask('راح تعطيه رتبة بصلاحيات خطيرة. متأكد؟')))return;
    if(m.id===S.meId&&remove.length&&!(await ask('راح تسحب رتب من نفسك، وممكن تفقد صلاحياتك في اللوحة. متأكد؟')))return;
    this.disabled=true;
    try{await api('/api/perms/members/'+id+'/roles',{method:'PUT',body:JSON.stringify({add:add,remove:remove})});toast('تم حفظ الرتب');closeModal();drawMembers();}catch(e){toast(e.message);this.disabled=false;}
  };
}
async function drawChannels(nf){
  if(!nf){var j=await api('/api/perms/channels');S.chans=j.channels;}
  var q=(S.permsQ||'').trim().toLowerCase();
  var view=q?'all':S.permsView;
  var list=view==='danger'?S.chans.filter(function(c){return c.hasDanger;}):S.chans.filter(function(c){return c.overwrites.length;});
  if(q)list=S.chans.filter(function(c){return c.name.toLowerCase().indexOf(q)>-1||(c.parent||'').toLowerCase().indexOf(q)>-1||c.overwrites.some(function(o){return o.name.toLowerCase().indexOf(q)>-1;});});
  var editing=S.level==='full'&&!!S.chEdit;
  var html=(editing?'<div class="warn">✏️ وضع التعديل شغّال لكل الشاتات: اضغط 🗑️ حذف جنب أي رتبة (أو عضو) لحذف كل صلاحياتها الخاصة من ذاك الشات.</div>':'')+list.map(function(c){
    var ovs=(view==='danger'?c.overwrites.filter(function(o){return o.dang.length;}):c.overwrites).map(function(o){
      return '<div class="prow"><span><b>'+(o.type==='role'?'👥 ':'👤 ')+esc(o.name)+'</b> '+(o.dang.length?permChips(o.dang,S.meta.channel):'<span class="chip safe">بدون صلاحيات خطيرة</span>')+'</span>'
       +'<span style="display:flex;gap:6px;flex-wrap:wrap"><button class="btn sm '+(S.level==='full'?'':'gray')+'" onclick="editOv(\''+c.id+'\',\''+o.id+'\')">'+(S.level==='full'?'✏️ تعديل':'👁️ عرض')+'</button>'
       +(editing?'<button class="btn sm danger" onclick="delOv(\''+c.id+'\',\''+o.id+'\')">🗑️ حذف</button>':'')+'</span></div>';
    }).join('');
    return '<div class="card"><div class="log-title"><span>'+c.icon+' '+esc(c.name)+'</span>'+(c.parent?'<span class="muted" style="font-size:12px">'+esc(c.parent)+'</span>':'')+(c.hasDanger?'<span class="badge high">صلاحيات خطيرة</span>':'')
     +'</div>'+ovs+'</div>';
  }).join('')||(q?'<div class="card center muted">ما لقيت شات بهذا الاسم</div>':'<div class="card center muted">ما فيه قنوات بصلاحيات خطيرة 👌</div>');
  if($('pbox'))$('pbox').innerHTML=html;
}
function toggleChEdit(){
  S.chEdit=!S.chEdit;
  var b=$('chEditBtn');if(b){b.className='tab'+(S.chEdit?' active':'');b.textContent=S.chEdit?'✅ إنهاء التعديل':'✏️ تعديل';}
  drawChannels(true);
}
async function delOv(cid,tid){
  var c=S.chans.find(function(x){return x.id===cid;});var o=c.overwrites.find(function(x){return x.id===tid;});
  var msg='تحذف كل الصلاحيات الخاصة بـ «'+o.name+'» ('+(o.type==='role'?'رتبة':'عضو')+') من شات #'+c.name+'؟\nترجع للإعدادات الافتراضية للشات، وما تقدر تتراجع بسهولة.';
  if(o.name==='@everyone')msg+='\n\n⚠️ هذي رتبة @everyone — حذفها ممكن يغيّر مين يشوف الشات ويكتب فيه!';
  if(!(await ask(msg)))return;
  try{await api('/api/perms/channels/'+cid+'/'+tid,{method:'DELETE'});toast('تم حذف الصلاحيات من الشات');drawChannels();}catch(e){toast(e.message);}
}
function editOv(cid,tid){
  var c=S.chans.find(function(x){return x.id===cid;});var o=c.overwrites.find(function(x){return x.id===tid;});
  var canEdit=S.level==='full';
  var rows=S.meta.channel.map(function(p){
    var st=o.allow.indexOf(p.k)>-1?'a':o.deny.indexOf(p.k)>-1?'d':'n';
    return '<div class="prow '+(p.danger==='critical'?'crit':p.danger==='high'?'hi':'')+'" data-k="'+p.k+'" data-s="'+st+'"><span>'+(p.danger?'<span class="chip '+p.danger+'">'+(p.danger==='critical'?'خطيرة جداً':'خطيرة')+'</span>':'')+pn(p)+'</span>'
     +'<div class="tri"><button class="a '+(st==='a'?'on':'')+'"'+(canEdit?' onclick="setTri(this,\'a\')"':' disabled')+'>✓</button><button class="n '+(st==='n'?'on':'')+'"'+(canEdit?' onclick="setTri(this,\'n\')"':' disabled')+'>—</button><button class="d '+(st==='d'?'on':'')+'"'+(canEdit?' onclick="setTri(this,\'d\')"':' disabled')+'>✗</button></div></div>';
  }).join('');
  modal('<h3>'+esc(c.name)+' — '+esc(o.name)+'</h3>'+(canEdit?'<p class="muted center" style="font-size:12px;margin-bottom:8px">✓ سماح &nbsp; — افتراضي &nbsp; ✗ منع</p>':'<div class="warn">ماعندك صلاحية التعديل — عرض فقط.</div>')+'<div style="max-height:60vh;overflow-y:auto">'+rows+'</div>'
   +'<div class="row" style="justify-content:flex-start;margin-top:14px">'+(canEdit?'<button class="btn" id="os">💾 حفظ</button><button class="btn danger" onclick="delOv(\''+cid+'\',\''+tid+'\')">🗑️ حذف من الشات</button>':'')+'<button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
  if(canEdit)$('os').onclick=async function(){
    var allow=[],deny=[];
    document.querySelectorAll('.modal .prow[data-k]').forEach(function(r){var s=r.getAttribute('data-s');if(s==='a')allow.push(r.getAttribute('data-k'));if(s==='d')deny.push(r.getAttribute('data-k'));});
    this.disabled=true;
    try{await api('/api/perms/channels/'+cid+'/'+tid,{method:'PUT',body:JSON.stringify({allow:allow,deny:deny,name:o.name})});toast('تم الحفظ');closeModal();drawChannels();}catch(e){toast(e.message);this.disabled=false;}
  };
}
function setTri(b,s){var row=b.closest('.prow');row.setAttribute('data-s',s);row.querySelectorAll('.tri button').forEach(function(x){x.classList.remove('on');});b.classList.add('on');}

/* ══ 🗂️ معالج الكاتجوريات ══ */
var CW=null;
function cwShow(html){
  var o=$('ov');
  if(!o||!o.classList.contains('blur')){modal(html);$('ov').classList.add('blur');}
  else o.querySelector('.modal').innerHTML=html;
}
async function catOpen(){
  cwShow('<h3>🗂️ تعديل الكاتجوريات</h3><div class="card center muted">جاري التحميل...</div>');
  try{
    var c=await api('/api/perms/categories'),r=await api('/api/perms/roles');
    CW={step:1,mode:'',cats:c.categories,roles:r.roles,sel:{},rs:{},pm:{},kids:null,busy:false};cwDraw();
  }catch(e){closeModal();toast(e.message);}
}
function cwIds(o){return Object.keys(o).filter(function(k){return o[k];});}
function cwItems(list,map,type,locked){
  return list.map(function(x){return '<label class="cw-item'+(map[x.id]?' on':'')+'"><input type="checkbox" data-t="'+type+'" data-id="'+x.id+'"'+(map[x.id]?' checked':'')+(locked?' disabled':'')+' onchange="cwCheck(this)"><span>'+(type==='sel'?'📁 ':'👥 ')+esc(x.name)+(type==='sel'?' <span class="muted">('+x.count+' شات)</span>':'')+'</span></label>';}).join('')||'<div class="card center muted">ما فيه شي</div>';
}
function cwCheck(i){CW[i.getAttribute('data-t')][i.getAttribute('data-id')]=i.checked;i.parentNode.classList.toggle('on',i.checked);}
function cwMode(b){CW.mode=b.getAttribute('data-v');CW.sel={};if(CW.mode==='all')CW.cats.forEach(function(c){CW.sel[c.id]=true;});cwDraw();}
function cwKids(b){CW.kids=b.getAttribute('data-v')==='1';cwDraw();}
function cwTri(b){var v=b.getAttribute('data-v');CW.pm[b.parentNode.getAttribute('data-k')]=v;b.parentNode.querySelectorAll('button').forEach(function(x){x.classList.toggle('on',x===b);});}
function cwCard(fn,v,on,txt){return '<button class="cw-card'+(on?' on':'')+'" data-v="'+v+'" onclick="'+fn+'(this)">'+txt+'</button>';}
function cwDraw(){
  var s=CW.step,body='',title=['','وش تبي تعدّل؟','الكاتجوريات','أي رتبة تبي تحط؟','وش الصلاحيات؟','الشاتات التابعة','تأكيد'][s];
  if(s===1)body='<div class="cw-pick">'+cwCard('cwMode','all',CW.mode==='all','🗂️<br>الكل')+cwCard('cwMode','some',CW.mode==='some','☑️<br>محدد')+'</div>';
  if(s===2)body='<div class="cw-list">'+cwItems(CW.cats,CW.sel,'sel',CW.mode==='all')+'</div>';
  if(s===3)body='<div class="cw-list">'+cwItems(CW.roles,CW.rs,'rs',false)+'</div>';
  if(s===4)body='<p class="muted center" style="font-size:12px">✓ سماح — بدون تغيير ✗ منع</p><div class="cw-list">'+S.meta.channel.map(function(p){
    var v=CW.pm[p.k]||'n';
    return '<div class="prow"><span>'+pn(p)+(p.danger?' <span class="chip '+p.danger+'">خطيرة</span>':'')+'</span><div class="tri" data-k="'+p.k+'">'+['a','n','d'].map(function(x){return '<button class="'+x+(v===x?' on':'')+'" data-v="'+x+'" onclick="cwTri(this)">'+(x==='a'?'✓':x==='d'?'✗':'—')+'</button>';}).join('')+'</div></div>';
  }).join('')+'</div>';
  if(s===5)body='<p class="center" style="margin-bottom:12px">تبي الشاتات التابعة للكاتجوريات ذي تنطبق عليها الصلاحيات؟</p><div class="cw-pick">'+cwCard('cwKids','1',CW.kids===true,'إي، طبّقها')+cwCard('cwKids','0',CW.kids===false,'لا، الكاتجوري بس')+'</div>';
  if(s===6){
    var names=function(list,map){return list.filter(function(x){return map[x.id];}).map(function(x){return esc(x.name);}).join('، ');};
    var perms=function(v){return S.meta.channel.filter(function(p){return CW.pm[p.k]===v;}).map(pn).join('، ')||'—';};
    body='<div class="cw-list"><div class="card">📁 '+names(CW.cats,CW.sel)+'</div><div class="card">👥 '+names(CW.roles,CW.rs)+'</div><div class="card">✓ '+perms('a')+'<br>✗ '+perms('d')+'</div><div class="card">'+(CW.kids?'مع الشاتات التابعة':'الكاتجوريات فقط')+'</div></div><div id="cwProg" class="center muted"></div>';
  }
  cwShow('<h3>🗂️ '+title+'</h3><div class="cw-steps">'+[1,2,3,4,5,6].map(function(n){return '<i class="'+(n<=s?'on':'')+'"></i>';}).join('')+'</div>'+body
    +'<div class="row" style="justify-content:space-between;margin-top:14px"><button class="btn gray" onclick="'+(s>1?'cwBack()':'closeModal()')+'">'+(s>1?'رجوع':'إلغاء')+'</button><button class="btn" id="cwNext" onclick="cwNext()">'+(s===6?'✅ طبّق':'التالي')+'</button></div>');
}
function cwBack(){if(CW.busy)return;CW.step--;cwDraw();}
async function cwNext(){
  var s=CW.step;
  if(s===1&&!CW.mode)return toast('اختر الكل أو محدد');
  if(s===2&&!cwIds(CW.sel).length)return toast('اختر كاتجوري واحد على الأقل');
  if(s===3&&!cwIds(CW.rs).length)return toast('اختر رتبة');
  var allow=Object.keys(CW.pm).filter(function(k){return CW.pm[k]==='a';}),deny=Object.keys(CW.pm).filter(function(k){return CW.pm[k]==='d';});
  if(s===4&&!allow.length&&!deny.length)return toast('حدد صلاحية وحدة على الأقل');
  if(s===5&&CW.kids===null)return toast('اختر إي أو لا');
  if(s<6){CW.step++;cwDraw();return;}
  if(CW.busy)return;CW.busy=true;$('cwNext').disabled=true;
  var w=CW,ids=cwIds(w.sel),ok=0,bad=[];
  for(var i=0;i<ids.length;i++){
    if($('cwProg'))$('cwProg').textContent='جاري التطبيق '+(i+1)+' من '+ids.length+'...';
    try{var r=await api('/api/perms/categories/apply',{method:'POST',body:JSON.stringify({id:ids[i],roles:cwIds(w.rs),allow:allow,deny:deny,children:w.kids})});ok+=r.done;bad=bad.concat(r.failed);}
    catch(e){bad.push(e.message);}
  }
  cwShow('<h3>'+(bad.length?'⚠️ خلص مع أخطاء':'✅ تم التطبيق')+'</h3><p class="center">انطبقت على '+ok+' قناة وكاتجوري</p><div class="cw-list">'+bad.map(function(x){return '<div class="card">'+esc(x)+'</div>';}).join('')+'</div><div class="row" style="margin-top:14px"><button class="btn" onclick="closeModal();drawChannels()">إغلاق</button></div>');
}

/* ══ 🌐 السيرفرات ══ */
var EX={id:'',last:''};
async function pgSrv(){
  $('main').onclick=null;
  $('main').innerHTML='<h2>🌐 السيرفرات</h2><button class="btn" style="width:100%;margin-bottom:12px" onclick="exNew()">➕ إنشاء سيرفر</button><div id="exbox"><div class="card center muted">جاري التحميل...</div></div>';
  try{
    var j=await api('/api/ext');if(S.page!=='srv')return;
    $('exbox').innerHTML=j.guilds.map(function(g){return '<div class="card"><h3>'+esc(g.name)+(g.present?'':' <span class="badge medium">البوت طلع منه</span>')+'</h3><div class="row" style="justify-content:flex-start;gap:8px"><button class="btn sm" data-id="'+g.id+'" data-name="'+esc(g.name)+'" data-mode="'+g.mode+'" onclick="exOpen(this)">🌐 ادخل السيرفر</button><button class="btn sm danger" data-id="'+g.id+'" onclick="exDel(this)">حذف</button></div></div>';}).join('')||'<div class="card center muted">ما أضفت أي سيرفر للحين</div>';
  }catch(e){$('exbox').innerHTML='<div class="card center muted">'+esc(e.message)+'</div>';}
}
function exNew(){
  modal('<h3>➕ إنشاء سيرفر</h3><input id="exId" inputmode="numeric" placeholder="آيدي السيرفر" style="width:100%"><div id="exMsg" style="margin-top:12px"></div><div class="row" style="justify-content:space-between;margin-top:14px"><button class="btn gray" onclick="closeModal()">إلغاء</button><button class="btn" onclick="exCheck(this)">التالي</button></div>');
  $('ov').classList.add('blur');
}
async function exCheck(b){
  EX.id=$('exId').value.trim();b.disabled=true;
  try{
    var r=await api('/api/ext/check',{method:'POST',body:JSON.stringify({id:EX.id})});
    if(!r.present)$('exMsg').innerHTML='<div class="warn">بوت الأمن السيبراني مو موجود بهذا السيرفر. <a href="'+esc(r.invite)+'" target="_blank" rel="noopener">أدخله من هنا</a> وبعدين اضغط التالي.</div>';
    else $('exMsg').innerHTML='<p class="center">✅ '+esc(r.name)+'</p>'+(r.audit?'':'<div class="warn">البوت ما عنده «عرض سجل التدقيق»، أعطه الصلاحية عشان يتسجل كل شي.</div>')+[['log','📜 لوق'],['rec','🎙️ تسجيلات'],['all','🗂️ الكل']].map(function(m){return '<button class="btn" style="width:100%;margin-bottom:8px" data-m="'+m[0]+'" onclick="exAdd(this)">'+m[1]+'</button>';}).join('');
  }catch(e){toast(e.message);}
  b.disabled=false;
}
async function exAdd(b){
  b.disabled=true;
  try{await api('/api/ext/add',{method:'POST',body:JSON.stringify({id:EX.id,mode:b.getAttribute('data-m')})});closeModal();toast('✅ انضاف السيرفر');pgSrv();}
  catch(e){toast(e.message);b.disabled=false;}
}
async function exDel(b){
  var id=b.getAttribute('data-id');
  if(!(await ask('تحذف السيرفر ولوقه كامل؟')))return;
  try{await api('/api/ext/'+id,{method:'DELETE'});pgSrv();}catch(e){toast(e.message);}
}
function exOpen(b){exEnter(b.getAttribute('data-id'),b.getAttribute('data-name'),b.getAttribute('data-mode'));}
function exEnter(id,name,mode){S.ext={id:id,name:name,mode:mode};closeModal();go(mode==='rec'?'xrec':'xlog');}
async function exPick(){
  modal('<h3>🌐 السيرفرات</h3><div id="expick" class="muted center">جاري التحميل...</div><div class="row" style="margin-top:14px"><button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
  $('ov').classList.add('blur');
  try{
    var j=await api('/api/ext');if(!$('expick'))return;
    $('expick').innerHTML=j.guilds.map(function(g){return '<button class="btn" style="width:100%;margin-bottom:8px" data-id="'+g.id+'" data-name="'+esc(g.name)+'" data-mode="'+g.mode+'" onclick="exOpen(this)"'+(g.present?'':' disabled')+'>'+esc(g.name)+'</button>';}).join('')||'ما فيه سيرفرات مضافة';
  }catch(e){toast(e.message);}
}
async function pgExt(){
  if(S.page==='xexit'){S.ext=null;go('logs');return;}
  var page=S.page,id=S.ext.id;$('main').onclick=null;
  $('main').innerHTML='<div class="card" style="border-color:var(--gold)">🌐 أنت الحين في: <b>'+esc(S.ext.name)+'</b> <button class="btn sm gray" onclick="go(this.value)" value="xexit">رجوع للأساسي</button></div><div id="exlist"></div><div class="center"><button class="btn gray" id="exmore" style="display:none" onclick="exLoad()">تحميل المزيد</button></div>';
  if(page==='xlog'){EX.id=id;EX.last='';exLoad();return;}
  if(page==='xrec'){exRec();return;}
  try{
    var j=await api('/api/ext/'+id+'/data/'+page.slice(1));if(S.page!==page||!S.ext||S.ext.id!==id)return;
    $('exlist').innerHTML=j.items.map(function(x){return '<div class="card"><h3>'+esc(x.t)+'</h3><div class="muted" style="white-space:pre-line">'+esc(x.s)+'</div></div>';}).join('')||'<div class="card center muted">ما فيه شي</div>';
  }catch(e){toast(e.message);}
}
async function exRec(){
  var id=S.ext.id;
  try{
    var j=await api('/api/ext/'+id+'/recinfo');if(S.page!=='xrec'||!$('exlist'))return;
    var ctl=S.recAdmin?'<div class="card"><select id="exroom" style="width:100%;margin-bottom:8px">'+j.rooms.map(function(r){return '<option value="'+r.id+'"'+(r.id===j.current?' selected':'')+'>'+esc(r.name)+'</option>';}).join('')+'</select><div class="row" style="justify-content:flex-start;gap:8px"><button class="btn" data-on="1" onclick="exRecSet(this)">⏺️ سجّل هذا الروم</button><button class="btn danger" onclick="exRecSet(this)">⏹️ إيقاف</button></div></div>':'';
    var now=j.rooms.find(function(r){return r.id===j.current;});
    $('exlist').innerHTML=ctl+'<div class="row" style="justify-content:space-between;margin:8px 0"><span>'+(now?'🔴 يسجّل: '+esc(now.name):'⚫ التسجيل واقف')+'</span><button class="btn sm gray" onclick="exRec()">🔄 تحديث</button></div>'
      +(j.clips.map(function(c){return '<div class="card"><b>👤 '+esc(c.user)+'</b><div class="muted" style="font-size:12px;margin:4px 0 8px">🎙️ '+esc(c.channel)+' • '+c.secs+' ثانية • '+fmt(c.createdAt)+'</div><button class="btn sm" data-c="'+c._id+'" onclick="exPlay(this)">▶️ استمع</button></div>';}).join('')||'<div class="card center muted">ما فيه تسجيلات للحين</div>');
  }catch(e){toast(e.message);}
}
async function exRecSet(b){
  b.disabled=true;
  try{await api('/api/ext/'+S.ext.id+'/rec',{method:'POST',body:JSON.stringify({channelId:b.getAttribute('data-on')?$('exroom').value:''})});await exRec();}
  catch(e){toast(e.message);b.disabled=false;}
}
async function exPlay(b){
  b.disabled=true;
  try{
    var j=await api('/api/ext/'+S.ext.id+'/clips/'+b.getAttribute('data-c'));
    var a=document.createElement('audio');a.controls=true;a.style.width='100%';a.src='data:audio/ogg;base64,'+j.audio;
    b.replaceWith(a);a.play().catch(function(){});
  }catch(e){toast(e.message);b.disabled=false;}
}

async function exLoad(){
  try{
    var j=await api('/api/ext/'+EX.id+'/events?before='+encodeURIComponent(EX.last));if(!$('exlist'))return;
    j.events.forEach(function(e){EX.last=e.createdAt;$('exlist').insertAdjacentHTML('beforeend','<div class="card"><h3>'+esc(e.title)+'</h3><div style="white-space:pre-line">'+esc(e.details)+'</div><div class="muted" style="font-size:12px;margin-top:8px">👤 '+esc(e.actorTag||'—')+' • '+fmt(e.createdAt)+'</div></div>');});
    if(!$('exlist').children.length)$('exlist').innerHTML='<div class="card center muted">ما فيه شي للحين</div>';
    $('exmore').style.display=j.events.length<40?'none':'';
  }catch(e){toast(e.message);}
}

/* ══ 🕵️ تقرير عضو مشبوه ══ */
async function susOpen(b){
  b.disabled=true;
  try{await api('/api/events/'+b.getAttribute('data-id')+'/sus-report',{method:'POST'});toast('✅ انرفع التقرير');}
  catch(e){toast(e.message);}
  b.disabled=false;
}

/* ══ ⚠️ إنذار من اللوق ══ */
function warnOpen(id){
  modal('<h3>⚠️ إرسال إنذار للعضو</h3><textarea id="wnText" rows="4" maxlength="800" style="width:100%">هذا تنبيه من الأمن السيبراني، انتبه لتصرفاتك داخل السيرفر.</textarea><div class="row" style="justify-content:space-between;margin-top:14px"><button class="btn gray" onclick="closeModal()">إلغاء</button><button class="btn danger" data-id="'+id+'" onclick="warnSend(this)">إرسال</button></div>');
  $('ov').classList.add('blur');
}
async function warnSend(b){
  b.disabled=true;
  try{await api('/api/events/'+b.getAttribute('data-id')+'/warn',{method:'POST',body:JSON.stringify({reason:$('wnText').value})});toast('✅ انرسل الإنذار');closeModal();}
  catch(e){toast(e.message);b.disabled=false;}
}

/* ══ إشعارات القيادة ══ */
/* ══ 👁️ المراقبة + 📂 رفع تحقيق ══ */
var WT={data:null};
function wLabel(t){return '<label style="display:block;color:#60a5fa;font-size:13px;margin:12px 0 6px">'+t+'</label>';}
function watchForm(req){
  return '<div class="muted" style="font-size:13px;line-height:1.9">'
    +(req?'ضع يوزر الشخص اللي تبيه تحت المراقبة. الطلب ما ينفّذ على طول — يوصل للقيادة السيبرانية (القائد والنائب) وينتظر اعتمادهم.'
         :'ضع يوزر الشخص (أو الآيدي). بعد الإرسال كل شي يسويه بالسيرفر يطلع باللوق بعلامة حمراء 🔴 (كتابة، رومات صوتية، رتب، إجراءات إدارية)، ويجيك تنبيه لو انعطى رتبة بصلاحيات خطيرة جداً أو ما تفاعل 5 أيام.')
    +'</div>'+wLabel('يوزر / آيدي الشخص')
    +'<input id="wTarget" placeholder="مثال: username أو 123456789012345678" autocomplete="off" style="width:100%">'
    +'<div class="row" style="justify-content:flex-start;gap:8px;margin-top:16px"><button class="btn" id="wSend" onclick="watchSend()">إرسال</button><button class="btn gray" onclick="closeModal()">إلغاء</button></div>';
}
async function openWatch(tab){
  if(S.level!=='full'){modal('<h3 style="color:#60a5fa">👁️ تعيين شخص تحت المراقبة</h3>'+watchForm(true));return;}
  modal('<h3>👁️ تعيين شخص تحت المراقبة</h3><div class="card center muted">جاري التحميل...</div>');
  try{WT.data=await api('/api/watch');}catch(e){closeModal();toast(e.message);return;}
  watchDraw(typeof tab==='string'?tab:'add');
}
function watchDraw(tab){
  var j=WT.data,tabs=[['add','➕ تعيين'],['list','👁️ تحت المراقبة ('+j.list.length+')'],['reqs','⏳ الطلبات ('+j.reqs.length+')']];
  var head='<h3 style="color:#60a5fa">👁️ تعيين شخص تحت المراقبة</h3><div class="row" style="justify-content:flex-start;flex-wrap:wrap;gap:6px;margin-bottom:10px">'
    +tabs.map(function(t){return '<button class="btn sm '+(t[0]===tab?'':'gray')+'" data-t="'+t[0]+'" onclick="watchDraw(this.dataset.t)">'+t[1]+'</button>';}).join('')+'</div>';
  var body='';
  if(tab==='add')body=watchForm(false);
  else if(tab==='list'){
    body=j.list.length?j.list.map(function(w){
      return '<div class="card" style="margin:8px 0;padding:10px"><div style="display:flex;align-items:center;gap:10px">'
        +(w.avatar?'<img src="'+esc(w.avatar)+'" style="width:36px;height:36px;border-radius:50%">':'')
        +'<div style="min-width:0;flex:1"><b>'+esc(w.tag)+'</b><div class="muted" style="font-size:11px;line-height:1.7">🆔 '+esc(w.id)+'<br>👤 عيّنه: '+esc(w.addedByTag||'—')+' • '+ago(w.addedAt)+'<br>🕒 آخر تفاعل: '+ago(w.lastActiveAt)+'</div></div></div>'
        +'<div class="row" style="justify-content:flex-start;flex-wrap:wrap;gap:6px;margin-top:8px"><button class="btn sm" data-id="'+esc(w.id)+'" data-t="'+esc(w.tag)+'" onclick="watchEvents(this)">📜 أعماله كاملة</button>'
        +'<button class="btn sm danger" data-id="'+esc(w.id)+'" data-t="'+esc(w.tag)+'" onclick="watchRemove(this)">❌ إلغاء المراقبة</button></div></div>';
    }).join(''):'<div class="card center muted">ما فيه أحد تحت المراقبة</div>';
  }else{
    body=j.reqs.length?j.reqs.map(function(r){
      return '<div class="card" style="margin:8px 0;padding:10px"><div style="display:flex;align-items:center;gap:10px">'
        +(r.userAvatar?'<img src="'+esc(r.userAvatar)+'" style="width:36px;height:36px;border-radius:50%">':'')
        +'<div style="min-width:0;flex:1"><b>'+esc(r.userTag)+'</b><div class="muted" style="font-size:11px;line-height:1.7">📨 الطلب من: '+esc(r.byTag)+' • '+ago(r.createdAt)+'</div></div></div>'
        +'<div class="row" style="justify-content:flex-start;gap:6px;margin-top:8px"><button class="btn sm ok" data-id="'+esc(r.id)+'" data-a="1" onclick="watchDecide(this)">✅ قبول</button>'
        +'<button class="btn sm danger" data-id="'+esc(r.id)+'" data-a="0" onclick="watchDecide(this)">✖ رفض</button></div></div>';
    }).join(''):'<div class="card center muted">ما فيه طلبات معلّقة</div>';
  }
  modal(head+'<div style="max-height:62vh;overflow:auto">'+body+'</div>'+(tab==='add'?'':'<div class="row" style="justify-content:flex-start;margin-top:12px"><button class="btn gray" onclick="closeModal()">إغلاق</button></div>'));
}
async function watchSend(){
  var el=$('wTarget'),v=(el&&el.value||'').trim();
  if(v.length<2){toast('اكتب يوزر أو آيدي الشخص');return;}
  var b=$('wSend');b.disabled=true;b.textContent='جاري الإرسال...';
  try{
    var r=await api('/api/watch',{method:'POST',body:JSON.stringify({target:v})});
    toast(r.requested?'📨 انرسل الطلب للقيادة السيبرانية — ينتظر اعتمادهم':'✅ '+r.tag+' صار تحت المراقبة');
    if(S.level==='full')openWatch('list');else closeModal();
  }catch(e){toast(e.message);b.disabled=false;b.textContent='إرسال';}
}
async function watchRemove(b){
  if(!(await ask('إلغاء المراقبة عن '+b.dataset.t+'؟')))return;
  try{await api('/api/watch/'+b.dataset.id+'/remove',{method:'POST'});toast('تم إلغاء المراقبة');}catch(e){toast(e.message);}
  openWatch('list');
}
async function watchDecide(b){
  var ap=b.dataset.a==='1';
  try{await api('/api/watch/req/'+b.dataset.id+'/decide',{method:'POST',body:JSON.stringify({approve:ap})});toast(ap?'✅ انقبل الطلب — صار تحت المراقبة':'تم رفض الطلب');}catch(e){toast(e.message);}
  openWatch(ap?'list':'reqs');
}
async function watchEvents(b){
  var id=b.dataset.id,tg=b.dataset.t;
  modal('<h3>📜 أعمال '+esc(tg)+'</h3><div class="card center muted">جاري التحميل...</div>');
  var j;try{j=await api('/api/watch/'+id+'/events');}catch(e){closeModal();toast(e.message);return;}
  modal('<h3 style="color:#ef4444">📜 أعمال '+esc(tg)+' الكاملة</h3><div class="muted" style="font-size:12px;margin-bottom:8px">آخر '+j.events.length+' عملية (الأحدث أول) — اللي عليه 🔴 من المراقبة</div>'
    +'<div style="max-height:64vh;overflow:auto">'+(j.events.length?j.events.map(evRow).join(''):'<div class="card center muted">ما فيه أعمال مسجّلة بعد</div>')+'</div>'
    +'<div class="row" style="justify-content:flex-start;margin-top:12px"><button class="btn gray" data-t="list" onclick="openWatch(this.dataset.t)">رجوع</button><button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
}
/* ⚖️ العقوبة المناسبة + 📨 القيادة العليا (على عمليات المراقبة) */
function watchPunish(eid){
  var opts=[['timeout:10','⏱️ تايم أوت 10 دقائق'],['timeout:60','⏱️ تايم أوت ساعة'],['timeout:360','⏱️ تايم أوت 6 ساعات'],['timeout:1440','⏱️ تايم أوت يوم'],['timeout:10080','⏱️ تايم أوت أسبوع'],['warn:0','⚠️ إنذار بالخاص'],['strip:0','🧹 سحب كل رتبه'],['kick:0','🥾 طرد من السيرفر'],['ban:0','🔨 حظر من السيرفر']];
  modal('<h3 style="color:#ef4444">⚖️ العقوبة المناسبة</h3>'+wLabel('السبب (اختياري — يوصل له بالإنذار ويتسجّل)')+'<input id="wpReason" maxlength="200" autocomplete="off" style="width:100%">'
    +'<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:14px">'
    +opts.map(function(o){return '<button class="btn sm '+(/kick|ban/.test(o[0])?'danger':'gray')+'" data-a="'+o[0]+'" data-e="'+eid+'" onclick="watchDoPunish(this)">'+o[1]+'</button>';}).join('')
    +'</div><div class="row" style="justify-content:flex-start;margin-top:14px"><button class="btn gray" onclick="closeModal()">إلغاء</button></div>');
}
async function watchDoPunish(b){
  var p=b.dataset.a.split(':'),reason=($('wpReason')&&$('wpReason').value||'').trim(),lbl=b.textContent,eid=b.dataset.e;
  if(!(await ask('تأكيد العقوبة: '+lbl+' ؟')))return;
  try{var r=await api('/api/watch/events/'+eid+'/punish',{method:'POST',body:JSON.stringify({action:p[0],minutes:Number(p[1])||0,reason:reason})});closeModal();toast('✅ تم: '+(r.msg||lbl));}
  catch(e){toast(e.message);}
}
async function watchHigh(b){
  if(!(await ask('إرسال هذي العملية للقيادة العليا؟')))return;
  b.disabled=true;
  try{await api('/api/watch/events/'+b.dataset.id+'/high',{method:'POST'});toast('📨 انرسلت للقيادة العليا');b.outerHTML='<span class="badge done">✅ أُرسل للقيادة العليا</span>';}
  catch(e){toast(e.message);b.disabled=false;}
}
/* 📂 رفع تحقيق على شخص */
function openInvest(){
  modal('<h3 style="color:#60a5fa">📂 رفع تحقيق على شخص</h3><div class="muted" style="font-size:12px;line-height:1.8">🛡️ طلب فتح ملف تحقيق – الأمن السيبراني<br>رقم الطلب ورقم الملف ومقدم الطلب والتاريخ يتعبّون تلقائياً.</div>'
    +wLabel('اسم المعني بالتحقيق (يوزر / آيدي)')+'<input id="ivTarget" autocomplete="off" style="width:100%">'
    +wLabel('سبب فتح الملف')+'<input id="ivReason" maxlength="300" autocomplete="off" style="width:100%">'
    +wLabel('ملخص الواقعة')+'<textarea id="ivSummary" rows="4" maxlength="1500" style="width:100%"></textarea>'
    +wLabel('الأدلة المرفقة (روابط أو وصف)')+'<textarea id="ivEvidence" rows="3" maxlength="1500" style="width:100%"></textarea>'
    +wLabel('وقت التحقيق (اختياري)')+'<input id="ivWhen" type="datetime-local" style="width:100%">'
    +'<div class="row" style="justify-content:flex-start;gap:8px;margin-top:16px"><button class="btn" id="ivSend" onclick="investSend()">إرسال</button><button class="btn gray" onclick="closeModal()">إلغاء</button></div>');
}
async function investSend(){
  var g=function(i){var e=$(i);return e?(e.value||'').trim():'';};
  var t=g('ivTarget'),r=g('ivReason'),s=g('ivSummary'),ev=g('ivEvidence'),w=g('ivWhen');
  if(t.length<2){toast('اكتب يوزر أو آيدي المعني');return;}
  if(r.length<3){toast('اكتب سبب فتح الملف');return;}
  if(s.length<3){toast('اكتب ملخص الواقعة');return;}
  var b=$('ivSend');b.disabled=true;b.textContent='جاري الإرسال...';
  try{
    var j=await api('/api/invest',{method:'POST',body:JSON.stringify({target:t,reason:r,summary:s,evidence:ev,when:w?new Date(w).toISOString():''})});
    closeModal();toast('✅ انرسل ملف التحقيق رقم '+j.fileNo);
  }catch(e){toast(e.message);b.disabled=false;b.textContent='إرسال';}
}
async function notifyLead(id,b){
  if(b)b.disabled=true;
  try{await api('/api/notices/op',{method:'POST',body:JSON.stringify({eventId:id})});toast('🔔 تم إرسال الإشعار لقائد الأمن السيبراني ونائبه');}
  catch(e){toast(e.message);if(b)b.disabled=false;}
}
async function evResolve(id,b){
  b.disabled=true;
  try{await api('/api/events/'+id+'/resolve',{method:'POST'});toast('تم حل العملية');loadEvents(true);openEv(id);}catch(e){toast(e.message);b.disabled=false;}
}
async function evRemedy(id,b){
  var lb=(S.evj&&S.evj.remedyLabel)||'',tt=(S.evj&&S.evj.title)||'';
  if(!(await ask('تنفيذ الإجراء: '+lb+'\n\n'+tt))){openEv(id);return;}
  try{var j=await api('/api/events/'+id+'/remedy',{method:'POST'});toast(j.msg||'تم');loadEvents(true);}catch(e){toast(e.message);}
  openEv(id);
}
S.nq=[];S.nShown=null;
function noticeSeen(n){api('/api/notices/'+n.id+'/seen',{method:'POST'}).catch(function(){});}
function noticeEnqueue(n){
  if(!n||!n.id||(n.type!=='allow'&&n.type!=='lead'&&n.type!=='task'&&S.level!=='full'))return;
  if(S.nq.some(function(x){return x.id===n.id;})||(S.nShown&&S.nShown.id===n.id))return;
  S.nq.push(n);
  if(!S.nShown)noticeNext();
}
function noticeNext(){
  var old=$('nov');if(old)old.remove();
  var n=S.nq.shift();
  if(!n){S.nShown=null;if(!$('ov'))unlockScroll();return;}
  S.nShown=n;
  var ty=n.type,isOp=ty==='op',isAllow=ty==='allow',isTask=ty==='task';
  var from='<div class="nfrom">'+(n.senderAvatar?'<img src="'+esc(n.senderAvatar)+'" alt="">':'')+'<div><b>'+esc(n.senderTag)+'</b><div class="log-meta">🕒 '+esc(ago(n.createdAt))+'</div></div></div>';
  var title,body,btns,cls='';
  if(isOp){
    title='🚨 إشعار عاجل من الأمن السيبراني';
    body='<p style="line-height:1.9">وصلك إشعار من العضو <b>'+esc(n.senderTag)+'</b> بخصوص عملية مشبوهة تحتاج مراجعتك.</p>'
      +'<div class="nq"><b>📌 '+esc(n.eventTitle||'عملية مشبوهة')+'</b>'+(n.subjectTag?'<div class="log-meta" style="margin-top:6px">🎯 العضو: <b>'+esc(n.subjectTag)+'</b></div>':'')+(n.eventDetails?'<div class="log-meta" style="margin-top:4px">'+esc(n.eventDetails)+'</div>':'')+'</div>';
    btns='<button class="btn" id="nv-view">👁️ شوفها</button>'+(n.canAllow?'<button class="btn ok" id="nv-allow">✅ السماح للعضو بالتعامل معه</button>':'')+'<button class="btn gray" id="nv-close">إغلاق</button>';
  }else if(isAllow){
    cls=' warn';title='⚠️ ضع العضو في روم الأعضاء المشتبه بهم في الديسكورد';
    body='<p style="line-height:1.9">سمح لك <b>'+esc(n.senderTag)+'</b> بالتعامل مع هذي الحالة.</p>'
      +'<div class="nq">🎯 العضو: <b>'+esc(n.subjectTag||'—')+'</b>'+(n.subjectId?'<div class="log-meta" dir="ltr" style="margin-top:4px">'+esc(n.subjectId)+'</div>':'')+'<div class="log-meta" style="margin-top:6px">📌 '+esc(n.eventTitle||'')+'</div></div>';
    btns='<button class="btn" id="nv-view">👁️ شوفها</button><button class="btn gray" id="nv-ok">✔️ تم</button>';
  }else if(ty==='lead'){
    title='📣 إشعار من القيادة';
    body='<p style="line-height:1.9">وصلك إشعار من <b>'+esc(n.senderTag)+'</b>:</p><div class="nq">'+esc(n.reason)+'</div>';
    btns='<button class="btn" id="nv-ok">✔️ تم الاطلاع</button>';
  }else if(isTask){
    var t=n.task;cls=' warn';title='📋 مهمة جديدة من القيادة';
    body='<p style="line-height:1.9">كلّفك <b>'+esc(t.assignerTag)+'</b> بمهمة:</p><div class="nq">'+esc(t.text)+'</div>'
      +'<div class="log-meta">⏳ المدة: <b>'+esc(minLabel(t.minutes))+'</b> — يبدأ العداد من لحظة ما تضغط «استلمت المهمة»</div>';
    btns='<button class="btn ok" id="nv-ack">✅ استلمت المهمة</button>';
  }else if(ty==='taskdone'||ty==='taskdue'){
    var dn=ty==='taskdone';cls=dn?' info':' warn';title=dn?'✅ تم إنجاز مهمة':'⏰ انتهى وقت مهمة';
    body='<p style="line-height:1.9">'+(dn?'العضو <b>'+esc(n.subjectTag)+'</b> أنجز المهمة:':'انتهى وقت مهمة العضو <b>'+esc(n.subjectTag)+'</b> ولم يسلّمها بعد:')+'</p><div class="nq">'+esc(n.reason)+(n.eventDetails?'<div class="log-meta" style="margin-top:6px">'+esc(n.eventDetails)+'</div>':'')+'</div>';
    btns='<button class="btn" id="nv-ok">✔️ تم الاطلاع</button><button class="btn gray" id="nv-tasks">📋 المهام</button>';
  }else{
    cls=' info';title='📣 إشعار من مسؤول الأفراد';
    body='<p style="line-height:1.9">رفع لك المسؤول <b>'+esc(n.senderTag)+'</b> إشعاراً بخصوص العضو <b>'+esc(n.subjectTag)+'</b>.</p>'
      +'<div class="nq"><div class="muted" style="font-size:12px;margin-bottom:4px">📝 سبب الإشعار</div>'+esc(n.reason)+'</div>';
    btns='<button class="btn" id="nv-ok">✔️ تم الاطلاع</button><button class="btn gray" id="nv-mem">👥 صفحة الأعضاء</button>';
  }
  var o=document.createElement('div');o.className='nov';o.id='nov';
  o.innerHTML='<div class="nbox'+cls+'"><h3>'+title+'</h3>'+from+body
    +'<div class="row" style="justify-content:flex-start;gap:8px;margin-top:14px;flex-wrap:wrap">'+btns+'</div></div>';
  document.body.appendChild(o);lockScroll();
  var done=function(){if(!isTask)noticeSeen(n);S.nShown=null;var x=$('nov');if(x)x.remove();};
  if($('nv-view'))$('nv-view').onclick=function(){done();openEv(n.eventId);setTimeout(noticeNext,0);};
  if($('nv-close'))$('nv-close').onclick=function(){done();noticeNext();};
  if($('nv-ok'))$('nv-ok').onclick=function(){done();noticeNext();};
  if($('nv-mem'))$('nv-mem').onclick=function(){done();go('members');noticeNext();};
  if($('nv-tasks'))$('nv-tasks').onclick=function(){done();go('members');noticeNext();setTimeout(openTasks,200);};
  if($('nv-allow'))$('nv-allow').onclick=function(){var b=this;b.disabled=true;allowNotice(n.id,function(ok){if(ok){done();noticeNext();}else b.disabled=false;});};
  if($('nv-ack'))$('nv-ack').onclick=async function(){
    var b=this;b.disabled=true;
    try{var j=await api('/api/tasks/'+n.task.id+'/ack',{method:'POST'});S.tOff=(j.now||Date.now())-Date.now();S.tasks=(S.tasks||[]).filter(function(x){return x.id!==j.task.id;});S.tasks.push(j.task);renderTaskBar();done();noticeNext();toast('تم استلام المهمة — بدأ العداد');}
    catch(e){toast(e.message);b.disabled=false;if(/مو متاحة/.test(e.message)){done();noticeNext();}}
  };
}
async function allowNotice(id,cb){
  try{await api('/api/notices/'+id+'/allow',{method:'POST'});toast('✅ تم السماح — وصلت العضو رسالة');if(cb)cb(true);}
  catch(e){toast(e.message);if(cb)cb(false);}
}
async function allowConfirm(a){
  if(a.allowed){toast('تم السماح لهذي الحالة من قبل');return;}
  if(await ask('تسمح للعضو '+a.senderTag+' بالتعامل مع العضو '+a.subjectTag+'؟'))allowNotice(a.id);
}
async function loadNotices(){
  try{var j=await api('/api/notices/pending');(j.notices||[]).forEach(noticeEnqueue);}catch(e){}
}
/* ══ مهام القيادة ══ */
function minLabel(m){m=+m||0;return (m&&m%1440===0)?(m/1440)+' يوم':((m&&m%60===0)?(m/60)+' ساعة':m+' دقيقة');}
function fmtLeft(ms){var neg=ms<0,s=Math.floor(Math.abs(ms)/1000),d=Math.floor(s/86400);s%=86400;var h=Math.floor(s/3600);s%=3600;var m=Math.floor(s/60);s%=60;var p=function(x){return (x<10?'0':'')+x;};return (neg?'+':'')+(d?d+'ي ':'')+((h||d)?p(h)+':':'')+p(m)+':'+p(s);}
function taskPop(t){return {id:'t'+t.id,type:'task',task:t,senderTag:t.assignerTag,senderAvatar:t.assignerAvatar||'',createdAt:t.createdAt};}
function tickTasks(){
  var now=Date.now()+(S.tOff||0);
  document.querySelectorAll('.ttim[data-due]').forEach(function(el){
    var due=+el.getAttribute('data-due'),left=due-now;
    el.textContent=left>=0?'⏳ '+fmtLeft(left):'⚠️ متأخرة '+fmtLeft(left);
    el.style.color=left>=0?(left<60000?'#f87171':'#fbbf24'):'#f87171';
  });
}
function renderTaskBar(){
  var bar=$('tbar'),list=(S.tasks||[]).filter(function(t){return t.status==='active';});
  if(!list.length){if(bar)bar.remove();document.documentElement.style.setProperty('--tbar-h','0px');return;}
  if(!bar){bar=document.createElement('div');bar.id='tbar';document.body.insertBefore(bar,document.body.firstChild);}
  bar.innerHTML=list.map(function(t){
    return '<div class="trow"><div class="ttxt" onclick="this.classList.toggle(\'open\')">📋 '+esc(t.text)+'<span class="log-meta"> — من '+esc(t.assignerTag)+'</span></div>'
      +'<div class="ttim" data-due="'+t.dueAt+'">⏳ --:--</div>'
      +'<button class="btn sm ok" onclick="taskDone(\''+t.id+'\',this)">✅ سوّيت المهمة</button></div>';
  }).join('');
  tickTasks();
  document.documentElement.style.setProperty('--tbar-h',bar.offsetHeight+'px');
}
async function loadTasks(){
  try{
    var j=await api('/api/tasks/mine');S.tOff=(j.now||Date.now())-Date.now();
    S.tasks=(j.tasks||[]).filter(function(t){return t.status==='active';});
    (j.tasks||[]).filter(function(t){return t.status==='pending';}).forEach(function(t){noticeEnqueue(taskPop(t));});
    renderTaskBar();
  }catch(e){}
}
async function taskDone(id,b){
  if(!(await ask('تأكيد إنك خلّصت المهمة؟')))return;
  try{await api('/api/tasks/'+id+'/done',{method:'POST'});toast('✅ تم تسليم المهمة للقيادة');}catch(e){toast(e.message);}
  loadTasks();
}
async function refreshTaskList(){
  var box=$('tk-list');if(!box)return;
  try{
    var j=await api('/api/tasks');S.tOff=(j.now||Date.now())-Date.now();
    if(!$('tk-list'))return;
    var ST={pending:['بانتظار الاستلام','medium'],active:['جارية','low'],done:['✅ منجزة','low'],cancelled:['🚫 ملغاة','high']};
    box.innerHTML=(j.tasks||[]).map(function(t){
      var st=ST[t.status]||['',''],cancelable=t.status==='pending'||t.status==='active';
      return '<div class="card" style="margin:8px 0;padding:12px"><div class="log-title">'+esc(t.targetTag)+' <span class="badge '+st[1]+'">'+st[0]+'</span></div>'
        +'<div class="nq" style="margin:6px 0;padding:8px">'+esc(t.text)+'</div>'
        +'<div class="log-meta">من '+esc(t.assignerTag)+' · '+esc(minLabel(t.minutes))+' · '+esc(ago(t.createdAt))+'</div>'
        +(t.status==='active'?'<div class="ttim" data-due="'+t.dueAt+'" style="margin-top:4px"></div>':'')
        +(t.status==='done'&&t.doneAt?'<div class="log-meta">🏁 أُنجزت: '+esc(fmt(t.doneAt))+'</div>':'')
        +(cancelable?'<div style="margin-top:8px"><button class="btn sm danger" onclick="cancelTask(\''+t.id+'\')">🚫 إلغاء المهمة</button></div>':'')+'</div>';
    }).join('')||'<div class="muted center" style="padding:14px">ما فيه مهام (آخر 3 أيام)</div>';
    tickTasks();
  }catch(e){box.innerHTML='<div class="muted">'+esc(e.message)+'</div>';}
}
function openTasks(){
  modal('<h3>📋 مهام الأعضاء</h3><div id="tk-list" class="muted center" style="padding:14px">جاري التحميل...</div><div class="row" style="justify-content:flex-start;margin-top:10px"><button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
  refreshTaskList();
}
async function cancelTask(id){
  if(!(await ask('تلغي هذي المهمة؟')))return openTasks();
  try{await api('/api/tasks/'+id+'/cancel',{method:'POST'});toast('تم إلغاء المهمة');}catch(e){toast(e.message);}
  openTasks();
}
function leadNotify(id){
  var m=(S.memMap||{})[id]||{},kind='notice';
  var lb='display:block;color:#60a5fa;font-size:13px;margin:12px 0 6px';
  var chips=[[5,'5 د'],[10,'10 د'],[30,'30 د'],[60,'ساعة'],[180,'3 ساعات'],[1440,'يوم'],[10080,'أسبوع']];
  modal('<h3>🔔 إرسال للعضو</h3><div class="muted" style="font-size:13px">إلى: <b>'+esc(m.tag||id)+'</b></div>'
    +'<div class="segb"><button class="btn sm" id="ln-k1">📣 إشعار</button><button class="btn sm gray" id="ln-k2">📋 مهمة</button></div>'
    +'<label style="'+lb+'" id="ln-lbl">نص الإشعار</label>'
    +'<textarea id="lnT" rows="5" maxlength="1500" placeholder="اكتب الإشعار اللي تبيه يوصل للعضو..." style="width:100%;background:rgba(255,255,255,.06);border:1px solid rgba(59,130,246,.35);border-radius:10px;color:#e2e8f0;padding:10px;font-family:inherit;font-size:14px;resize:vertical"></textarea>'
    +'<div id="ln-dur" style="display:none"><label style="'+lb+'">مدة المهمة (تبدأ من لحظة استلام العضو لها)</label>'
    +'<div class="chips">'+chips.map(function(c){return '<button class="btn sm gray" data-m="'+c[0]+'">'+c[1]+'</button>';}).join('')+'</div>'
    +'<div class="row" style="justify-content:flex-start;gap:8px;align-items:center"><input type="number" id="lnN" min="1" value="10" style="width:90px;background:rgba(255,255,255,.06);border:1px solid rgba(59,130,246,.35);border-radius:10px;color:#e2e8f0;padding:9px 10px;font:inherit">'
    +'<select id="lnU"><option value="1">دقيقة</option><option value="60">ساعة</option><option value="1440">يوم</option></select></div></div>'
    +'<div class="row" style="justify-content:flex-start;gap:8px;margin-top:14px"><button class="btn" id="lnGo">📤 إرسال</button><button class="btn gray" onclick="closeModal()">إلغاء</button></div>');
  var setK=function(k){kind=k;$('ln-k1').className='btn sm'+(k==='notice'?'':' gray');$('ln-k2').className='btn sm'+(k==='task'?'':' gray');
    $('ln-lbl').textContent=k==='task'?'نص المهمة':'نص الإشعار';$('ln-dur').style.display=k==='task'?'block':'none';
    $('lnT').placeholder=k==='task'?'مثال: اقعد راقب الشات 10 دقايق / عطني تقرير الإحصائيات حق الأسبوع الماضي':'اكتب الإشعار اللي تبيه يوصل للعضو...';};
  $('ln-k1').onclick=function(){setK('notice');};$('ln-k2').onclick=function(){setK('task');};
  document.querySelectorAll('#ov .chips [data-m]').forEach(function(b){b.onclick=function(){
    var v=+b.getAttribute('data-m'),u=(v%1440===0)?1440:((v%60===0)?60:1);
    $('lnU').value=String(u);$('lnN').value=String(v/u);if($('lnU')._sync)$('lnU')._sync();};});
  $('lnGo').onclick=async function(){
    var t=($('lnT').value||'').trim();
    if(t.length<3){toast(kind==='task'?'اكتب نص المهمة':'اكتب نص الإشعار');return;}
    var mins=Math.round((+$('lnN').value||0)*(+$('lnU').value||1));
    if(kind==='task'&&!(mins>=1&&mins<=10080)){toast('مدة المهمة من دقيقة إلى 7 أيام');return;}
    this.disabled=true;
    try{await api('/api/members/'+id+'/notify',{method:'POST',body:JSON.stringify({kind:kind,text:t,minutes:mins,tag:m.tag||''})});closeModal();toast(kind==='task'?'📋 تم إرسال المهمة':'📣 تم إرسال الإشعار');}
    catch(e){toast(e.message);this.disabled=false;}
  };
}

/* ══ قوائم الموقع بدل قوائم الآيفون (اختيار + تاريخ) ══ */
function pickList(title,items,cur,cb){
  var old=$('pov');if(old)old.remove();
  var o=document.createElement('div');o.className='pov';o.id='pov';
  o.innerHTML='<div class="pbox"><h3>'+esc(title||'اختر')+'</h3>'+items.map(function(x,i){return '<button class="pit'+(String(x.v)===String(cur)?' on':'')+'" data-i="'+i+'">'+esc(x.t)+'</button>';}).join('')+'<button class="btn gray" id="pov-x" style="width:100%;margin-top:6px">إلغاء</button></div>';
  o.addEventListener('mousedown',function(e){if(e.target===o)o.remove();});
  document.body.appendChild(o);
  o.querySelectorAll('.pit').forEach(function(b){b.onclick=function(){var x=items[+b.getAttribute('data-i')];o.remove();cb(x);};});
  $('pov-x').onclick=function(){o.remove();};
  var on=o.querySelector('.pit.on');if(on&&on.scrollIntoView)on.scrollIntoView({block:'center'});
}
function pickDate(cur,cb){
  var d=cur?new Date(cur+'T00:00:00'):new Date(),y=d.getFullYear(),m=d.getMonth();
  var MN=['يناير','فبراير','مارس','أبريل','مايو','يونيو','يوليو','أغسطس','سبتمبر','أكتوبر','نوفمبر','ديسمبر'],WD=['أحد','اثنين','ثلاثاء','أربعاء','خميس','جمعة','سبت'];
  var old=$('pov');if(old)old.remove();
  var o=document.createElement('div');o.className='pov';o.id='pov';
  o.addEventListener('mousedown',function(e){if(e.target===o)o.remove();});
  document.body.appendChild(o);
  var p2=function(x){return (x<10?'0':'')+x;},tdy=new Date(),tds=tdy.getFullYear()+'-'+p2(tdy.getMonth()+1)+'-'+p2(tdy.getDate());
  function draw(){
    var first=new Date(y,m,1).getDay(),days=new Date(y,m+1,0).getDate(),h='';
    WD.forEach(function(w){h+='<div class="ph">'+w+'</div>';});
    for(var i=0;i<first;i++)h+='<div></div>';
    for(var k=1;k<=days;k++){var v=y+'-'+p2(m+1)+'-'+p2(k);h+='<button class="pd'+(v===cur?' on':'')+(v===tds?' td':'')+'" data-v="'+v+'">'+k+'</button>';}
    o.innerHTML='<div class="pbox"><div class="row" style="justify-content:space-between;align-items:center"><button class="btn sm gray" id="pd-p">السابق</button><b>'+MN[m]+' '+y+'</b><button class="btn sm gray" id="pd-n">التالي</button></div><div class="pcal">'+h+'</div><div class="row" style="justify-content:flex-start;gap:8px"><button class="btn sm" id="pd-t">اليوم</button><button class="btn sm gray" id="pd-x">إلغاء</button></div></div>';
    $('pd-p').onclick=function(){m--;if(m<0){m=11;y--;}draw();};
    $('pd-n').onclick=function(){m++;if(m>11){m=0;y++;}draw();};
    $('pd-t').onclick=function(){o.remove();cb(tds);};
    $('pd-x').onclick=function(){o.remove();};
    o.querySelectorAll('.pd').forEach(function(b){b.onclick=function(){o.remove();cb(b.getAttribute('data-v'));};});
  }
  draw();
}
function upgradeUI(root){
  (root||document).querySelectorAll('select:not([data-ui])').forEach(function(sel){
    sel.setAttribute('data-ui','1');sel.style.display='none';
    var b=document.createElement('button');b.type='button';b.className='selbtn';
    var sync=function(){var op=sel.options[sel.selectedIndex];b.textContent=(op?op.text:'اختر')+' ▾';};
    sync();sel._sync=sync;
    b.onclick=function(){
      var items=[].map.call(sel.options,function(op){return {v:op.value,t:op.text};});
      pickList(sel.getAttribute('aria-label')||'اختر',items,sel.value,function(x){sel.value=x.v;sync();sel.dispatchEvent(new Event('change',{bubbles:true}));});
    };
    sel.parentNode.insertBefore(b,sel.nextSibling);
  });
  (root||document).querySelectorAll('input[type=date]:not([data-ui])').forEach(function(inp){
    inp.setAttribute('data-ui','1');inp.style.display='none';
    var b=document.createElement('button');b.type='button';b.className='selbtn';b.style.gridColumn=inp.style.gridColumn||'';
    var MN=['يناير','فبراير','مارس','أبريل','مايو','يونيو','يوليو','أغسطس','سبتمبر','أكتوبر','نوفمبر','ديسمبر'];
    var sync=function(){var v=inp.value;if(v){var a=v.split('-');b.textContent=(+a[2])+' '+MN[(+a[1])-1]+' '+a[0]+' 📅';}else b.textContent='اختر التاريخ 📅';};
    sync();inp._sync=sync;
    b.onclick=function(){pickDate(inp.value,function(v){inp.value=v;sync();inp.dispatchEvent(new Event('input',{bubbles:true}));inp.dispatchEvent(new Event('change',{bubbles:true}));});};
    inp.parentNode.insertBefore(b,inp.nextSibling);
  });
}
function startUI(){
  if(S.uiOn)return;S.uiOn=true;
  var t=null;
  new MutationObserver(function(){clearTimeout(t);t=setTimeout(function(){upgradeUI(document.body);},30);}).observe(document.body,{childList:true,subtree:true});
  upgradeUI(document.body);
  setInterval(function(){document.querySelectorAll('[data-ui]').forEach(function(x){if(x._sync)x._sync();});},700);
  setInterval(tickTasks,1000);
}

function memberNotice(id){
  var m=(S.memMap||{})[id]||{};
  var lb='display:block;color:#60a5fa;font-size:13px;margin:12px 0 6px';
  modal('<h3 style="color:#60a5fa">📣 إشعار القيادة</h3>'
    +'<div class="muted" style="font-size:13px;line-height:1.8">راح يوصل الإشعار لقائد الأمن السيبراني ونائبه (منبثق بالموقع + رسالة بالخاص) بخصوص: <b>'+esc(m.tag||id)+'</b></div>'
    +'<label style="'+lb+'">سبب الإشعار</label>'
    +'<textarea id="mnR" rows="5" maxlength="600" placeholder="مثال: تأخر عن الدوام / سوّى كذا..." style="width:100%;background:rgba(255,255,255,.06);border:1px solid rgba(59,130,246,.35);border-radius:10px;color:#e2e8f0;padding:10px;font-family:inherit;font-size:14px;resize:vertical"></textarea>'
    +'<div class="row" style="justify-content:flex-start;gap:8px;margin-top:14px"><button class="btn" id="mnGo">📤 إرسال</button><button class="btn gray" onclick="closeModal()">إلغاء</button></div>');
  $('mnR').focus();
  $('mnGo').onclick=async function(){
    var r=($('mnR').value||'').trim();
    if(r.length<3){toast('اكتب سبب الإشعار');return;}
    this.disabled=true;
    try{await api('/api/notices/member',{method:'POST',body:JSON.stringify({memberId:id,reason:r,tag:m.tag||''})});closeModal();toast('📣 تم إرسال الإشعار للقيادة');}
    catch(e){toast(e.message);this.disabled=false;}
  };
}

/* ══ أعضاء الأمن السيبراني (للقائد والنائب) ══ */
var RANK_AR={leader:'👑 قائد',deputy:'🥈 نائب',member:'عضو'};
async function pgMembers(){
  $('main').innerHTML='<h2>👥 أعضاء الأمن السيبراني</h2><div class="card center muted">جاري التحميل...</div>';
  try{
    var j=await api('/api/members');if(S.page!=='members')return;
    S.meRank=j.meRank;S.memMap={};
    var html='<h2>👥 أعضاء الأمن السيبراني ('+j.members.length+')</h2><div class="muted" style="font-size:12px;margin:-4px 0 8px">👆 اضغط على بطاقة العضو لعرض آخر نشاط له في السيرفر</div>'+(S.level==='full'?'<div class="row" style="justify-content:flex-start;margin:6px 0 10px"><button class="btn sm" onclick="openTasks()">📋 مهام الأعضاء</button></div>':'');
    html+=j.members.map(function(m){
      S.memMap[m.id]=m;
      var last=m.lastLoginAt?fmt(m.lastLoginAt):'لم يسجّل الدخول للوحة بعد';
      var dur=(m.durationMin!=null)?'⏱️ قعد آخر مرة: '+m.durationMin+' دقيقة':'';
      var canDismiss=S.level==='full'&&m.id!==S.meId&&!(m.rank==='leader'&&S.meRank!=='leader');
      return '<div class="card" data-mid="'+esc(m.id)+'" style="cursor:pointer"><div class="bot"><img src="'+esc(m.avatar)+'" alt=""><div style="flex:1;min-width:200px">'
        +'<div class="log-title">'+esc(m.tag)+' <span class="badge '+(m.rank==='leader'?'high':m.rank==='deputy'?'medium':'low')+'">'+RANK_AR[m.rank]+'</span>'+(m.mgr?' <span class="badge medium">🗂️ مسؤول الأفراد</span>':'')+'</div>'
        +'<div class="log-meta">🕒 آخر دخول للوحة: '+last+'</div>'
        +(dur?'<div class="log-meta">'+dur+'</div>':'')
        +'<div class="log-meta" style="color:#60a5fa">🕵️ اضغط لعرض نشاطه في السيرفر</div></div>'
        +((S.level==='mgr'&&m.id!==S.meId&&m.rank==='member')?'<button class="btn sm" onclick="memberNotice(\''+m.id+'\')">📣 إشعار القيادة</button>':'')
        +((S.level==='full'&&m.id!==S.meId)?'<button class="btn sm" onclick="leadNotify(\''+m.id+'\')">🔔 إشعار</button>':'')
        +(canDismiss?'<button class="btn sm danger" onclick="dismissMember(\''+m.id+'\',\''+esc(m.tag).replace(/'/g,'')+'\')">🚫 فصل</button>':(S.level==='full'?'<span class="muted" style="font-size:12px">'+(m.id===S.meId?'أنت':'🔒 القائد')+'</span>':(m.id===S.meId?'<span class="muted" style="font-size:12px">أنت</span>':'')))+'</div></div>';
    }).join('')||'<div class="card center muted">ما فيه أعضاء بعد</div>';
    $('main').innerHTML=html;
    $('main').onclick=function(ev){
      if(ev.target.closest('button,a'))return;
      if(window.getSelection&&String(window.getSelection()))return;
      var c=ev.target.closest('[data-mid]');if(c)openAct(c.getAttribute('data-mid'));
    };
  }catch(e){toast(e.message);}
}
var ST_AR={online:'🟢 أونلاين',idle:'🌙 خامل',dnd:'⛔ مشغول',offline:'⚫ أوفلاين',invisible:'⚫ أوفلاين',unknown:'❔ غير معروف'};
function actHead(b,id){
  return '<div class="card" style="margin:8px 0;padding:12px"><div class="mlist" style="border:none;padding:0;align-items:flex-start">'+(b.avatar?'<img src="'+esc(b.avatar)+'" alt="">':'')
    +'<div style="flex:1;min-width:0"><b>'+esc(b.tag||id)+'</b>'+(b.rank&&RANK_AR[b.rank]?' <span class="badge '+(b.rank==='leader'?'high':b.rank==='deputy'?'medium':'low')+'">'+RANK_AR[b.rank]+'</span>':'')
    +(b.name?'<div class="log-meta">🏷️ اسمه في السيرفر: '+esc(b.name)+'</div>':'')
    +'<div class="log-meta">🆔 '+esc(id)+cpb(id,'تم نسخ الآيدي','نسخ الآيدي')+'</div></div></div></div>';
}
async function openAct(id){
  S.actId=id;var b=(S.memMap||{})[id]||{};
  modal('<div id="actinfo" style="max-height:70vh;overflow-y:auto"><h3>🕵️ نشاط العضو</h3>'+actHead(b,id)+'<div class="card center muted">جاري التحميل...</div></div><div class="row" style="justify-content:flex-start;margin-top:14px"><button class="btn gray" onclick="closeModal()">إغلاق</button></div>');
  try{
    var j=await api('/api/members/'+id+'/activity');
    var pj=null;try{pj=await api('/api/members/'+id+'/panel');}catch(x){}
    if(S.actId!==id||!$('actinfo'))return;
    drawAct(j,b,pj);
  }catch(e){if(S.actId===id&&$('actinfo'))$('actinfo').innerHTML='<h3>🕵️ نشاط العضو</h3>'+actHead(b,id)+'<div class="card center muted">'+esc(e.message)+'</div>';}
}
function actPanel(pj){
  var ev=(pj&&pj.events)||[];
  var h='<div class="card" style="margin:8px 0;padding:12px"><div class="muted" style="font-size:12px;margin-bottom:6px">🛠️ آخر ما سوّاه في اللوحة (دخول وإجراءات)</div>';
  if(!ev.length)return h+'<span class="muted">ما سوّى شي في اللوحة بعد</span></div>';
  return h+ev.map(function(x){return '<div class="prow"><span>'+esc(x.title)+(x.details?'<div class="log-meta">'+esc(x.details)+'</div>':'')+'</span><span class="muted" style="font-size:11px;white-space:nowrap">'+esc(fmt(x.at))+'</span></div>';}).join('')+'</div>';
}
function drawAct(a,b,pj){
  var box=$('actinfo');if(!box)return;
  var hb={tag:a.tag||b.tag,avatar:a.avatar||b.avatar,rank:b.rank,name:a.name};
  var on=a.presenceOk&&a.status&&a.status!=='offline'&&a.status!=='unknown';
  var stTxt=a.presenceOk?(ST_AR[a.status]||ST_AR.unknown):'⚠️ تتبّع الحالة غير مفعّل (Presence Intent)';
  var since=a.trackedSince?fmt(Number(a.trackedSince)):'';
  var lastOn;
  if(on)lastOn='<b>الحين</b> <span class="muted" style="font-size:11px">(متصل)</span>';
  else if(a.lastOnlineAt)lastOn='<b>'+esc(fmt(a.lastOnlineAt))+'</b> <span class="muted" style="font-size:11px">('+ago(a.lastOnlineAt)+')</span>';
  else lastOn='<span class="muted">ما سجّلنا له أونلاين'+(since?' من بدأ التتبّع ('+esc(since)+')':'')+'</span>';
  var joined=a.joinedAt?'<b>'+esc(fmt(a.joinedAt))+'</b> <span class="muted" style="font-size:11px">('+ago(a.joinedAt)+')</span>':'<span class="muted">'+(a.inServer?'غير معروف':'⚠️ مو موجود بالسيرفر')+'</span>';
  var rows='<div class="card" style="margin:8px 0;padding:6px 12px">'
    +'<div class="prow"><span class="muted">📶 الحالة الحين</span><b>'+stTxt+'</b></div>'
    +'<div class="prow"><span class="muted">🕒 آخر مرة أونلاين</span><span style="text-align:left">'+lastOn+'</span></div>'
    +'<div class="prow" style="border:none"><span class="muted">📥 دخل السيرفر</span><span style="text-align:left">'+joined+'</span></div></div>';
  var lm=a.lastMsg,msg;
  if(lm){
    msg='<div class="card" style="margin:8px 0;padding:12px"><div class="muted" style="font-size:12px;margin-bottom:4px">💬 آخر رسالة له في السيرفر</div>'
      +'<div class="log-meta">🕒 '+esc(fmt(lm.at))+' <span class="muted">('+ago(lm.at)+')</span>'+(lm.channel?' &nbsp;•&nbsp; #'+esc(lm.channel):'')+'</div>'
      +'<div class="log-det" style="margin-top:6px;white-space:pre-wrap">'+(lm.content?esc(lm.content):'<span class="muted">(بدون نص)</span>')+'</div>'
      +(lm.att?'<div class="log-meta">📎 '+lm.att+' مرفق</div>':'')
      +(lm.url&&/^https:\/\/discord\.com\//.test(lm.url)?'<div style="margin-top:8px"><a class="btn sm gray" href="'+esc(lm.url)+'" target="_blank" rel="noopener">🔗 فتح الرسالة في ديسكورد</a></div>':'')+'</div>';
  }else msg='<div class="card" style="margin:8px 0;padding:12px"><div class="muted" style="font-size:12px;margin-bottom:4px">💬 آخر رسالة له في السيرفر</div><span class="muted">ما لقينا له رسالة'+(since?' من بدأ التتبّع ('+esc(since)+')':'')+'</span></div>';
  box.innerHTML='<h3>🕵️ نشاط العضو</h3>'+actHead(hb,a.id)+rows+msg+actPanel(pj);
}
async function dismissMember(id,name){
  if(!(await ask('متأكد تبي تفصل '+name+' من الأمن السيبراني؟\nراح تنسحب رتبته من ديسكورد وما يقدر يدخل اللوحة إلا إذا ترجعت له الرتبة.')))return;
  try{await api('/api/members/'+id+'/dismiss',{method:'POST'});toast('تم الفصل');pgMembers();}catch(e){toast(e.message);}
}

/* ══ قائمة السب (للقائد والنائب) ══ */
var PROF={list:[],total:0,stt:'unknown',q:''};
async function pgProf(){
  $('main').innerHTML='<h2 style="margin-bottom:6px">🤬 قائمة السب</h2>'
   +'<div class="muted" style="font-size:12px;line-height:1.9;margin-bottom:10px">أي كلمة تنحط هنا، لو أحد قالها بالروم الصوتي ينزل إشعار باللوق فيه مقطع التسجيل (5 دقايق قبل + 5 بعد) وزر التسجيل كامل. وكل مرة تنقال تنحسب لها.</div>'
   +'<div id="prof-st"></div>'
   +'<div class="card"><div class="muted" style="font-size:12px;margin-bottom:6px">➕ إضافة كلمة (تقدر تكتب كذا كلمة بينها فاصلة أو سطر جديد)</div>'
   +'<textarea id="prof-in" rows="2" maxlength="600" placeholder="مثال: زق، كلمة ثانية" style="width:100%;box-sizing:border-box;resize:vertical"></textarea>'
   +'<div class="row" style="justify-content:flex-start;gap:8px;margin-top:8px"><button class="btn" onclick="profAdd()">➕ إضافة للقائمة</button></div></div>'
   +'<div class="row" style="gap:8px;margin:10px 0;align-items:center"><input id="prof-q" placeholder="🔍 بحث بالقائمة" oninput="PROF.q=this.value;profPaint()" style="flex:1;min-width:0"><span id="prof-sum" class="muted" style="font-size:12px;white-space:nowrap"></span></div>'
   +'<div id="prof-box"><div class="card center muted">جاري التحميل...</div></div>';
  await profLoad();
  clearInterval(S.timer);
  S.timer=setInterval(function(){if(S.page==='prof'&&!$('ov')&&document.activeElement&&document.activeElement.id!=='prof-in'&&document.activeElement.id!=='prof-q')profLoad();},10000);
}
async function profLoad(){
  try{var j=await api('/api/prof/words');if(S.page!=='prof')return;PROF.list=j.words||[];PROF.total=j.total||0;PROF.stt=j.stt;profPaint();}
  catch(e){if($('prof-box')&&!PROF.list.length)$('prof-box').innerHTML='<div class="card center muted">'+esc(e.message)+'</div>';}
}
function profPaint(){
  var st=$('prof-st');
  if(st)st.innerHTML=(PROF.stt==='off'||PROF.stt==='err')?'<div class="warn" style="margin-bottom:10px">⚠️ كشف الكلام غير شغّال بالبوت'+(PROF.stt==='err'?' (الخدمة ترجع أخطاء — تأكد من مفتاح تحويل الصوت لنص)':' (مفتاح تحويل الصوت لنص ناقص)')+'. القائمة تنحفظ لكن ما راح ينحسب شي لين يشتغل.</div>':'';
  var q=PROF.q.trim().toLowerCase();
  var rows=PROF.list.filter(function(w){return !q||String(w.word).toLowerCase().indexOf(q)>=0;});
  var sum=$('prof-sum');if(sum)sum.textContent=PROF.list.length+' كلمة • '+PROF.total+' مرة';
  $('prof-box').innerHTML=rows.map(function(w){
    return '<div class="card" style="'+(w.enabled?'':'opacity:.6')+'"><div class="row" style="justify-content:space-between;align-items:center;gap:8px">'
      +'<div class="log-title" style="margin:0;font-size:18px">'+esc(w.word)+(w.enabled?'':' <span class="badge low">⏸️ موقوفة</span>')+'</div>'
      +'<span class="badge '+(w.count?'high':'low')+'">🔢 '+w.count+' مرة</span></div>'
      +'<div class="log-meta" style="margin-top:6px">➕ أضافها: '+esc(w.addedByTag)+' &nbsp;•&nbsp; 🕒 '+fmt(w.addedAt)+'</div>'
      +(w.lastAt?'<div class="log-meta">🗣️ آخر مرة: '+esc(w.lastByTag||'-')+' — '+ago(w.lastAt)+'</div>':'<div class="log-meta">🗣️ ما انقالت للحين</div>')
      +'<div class="row" style="justify-content:flex-start;gap:6px;margin-top:8px">'
      +'<button class="btn sm gray" onclick="profToggle(\''+w.id+'\')">'+(w.enabled?'⏸️ إيقاف':'▶️ تشغيل')+'</button>'
      +'<button class="btn sm gray" onclick="profReset(\''+w.id+'\')">🔄 تصفير العدّاد</button>'
      +'<button class="btn sm danger" onclick="profDel(\''+w.id+'\')">🗑️ حذف</button></div></div>';
  }).join('')||'<div class="card center muted">'+(PROF.list.length?'ما فيه كلمة مطابقة للبحث':'القائمة فاضية — أضف أول كلمة من فوق')+'</div>';
}
function profGet(id){for(var i=0;i<PROF.list.length;i++)if(PROF.list[i].id===id)return PROF.list[i];return null;}
async function profAdd(){
  var t=$('prof-in');if(!t||!t.value.trim()){toast('اكتب كلمة أول');return;}
  try{var j=await api('/api/prof/words',{method:'POST',body:JSON.stringify({words:t.value})});t.value='';toast('تمت إضافة '+j.added+' كلمة'+((j.skipped&&j.skipped.length)?' • تخطيت: '+j.skipped.join('، '):''));profLoad();}
  catch(e){toast(e.message);}
}
async function profDel(id){var w=profGet(id);if(!w)return;if(!(await ask('تحذف الكلمة «'+w.word+'» من القائمة؟\nانقالت '+w.count+' مرة، وعدّادها يروح معها.')))return;
  try{await api('/api/prof/words/'+id,{method:'DELETE'});toast('تم الحذف');profLoad();}catch(e){toast(e.message);}}
async function profToggle(id){try{var j=await api('/api/prof/words/'+id+'/toggle',{method:'POST'});toast(j.enabled?'تم التشغيل':'تم الإيقاف');profLoad();}catch(e){toast(e.message);}}
async function profReset(id){var w=profGet(id);if(!w)return;if(!(await ask('تصفّر عدّاد «'+w.word+'»؟ (الحين '+w.count+')')))return;
  try{await api('/api/prof/words/'+id+'/reset',{method:'POST'});toast('تم التصفير');profLoad();}catch(e){toast(e.message);}}

/* ══ بوت تسجيل الرومات (لصاحب الصفحة فقط) ══ */
var REC_ST={recording:'🔴 يسجّل الآن',live:'🟢 شغّال — ينتظر أحد يدخل الروم',starting:'🟡 جاري التشغيل...',error:'❌ فيه مشكلة',off:'⚫ متوقف',paused:'⏸️ موقوف — ما يسجّل',ops:'📻 مركز العمليات الذكي — شغّال بالتردد'};
async function pgRec(){
  $('main').innerHTML='<div class="row" style="justify-content:space-between;align-items:center;margin-bottom:10px"><h2 style="margin:0">🎙️ بوت تسجيل الرومات</h2><button class="btn" id="recNew">➕ إنشاء بوت</button></div>'
    +'<div class="muted" style="font-size:12px;margin-bottom:10px">البوت يدخل الروم أول ما يدخله أحد ويسجّل الصوت، ويطلع باللوق زر «التسجيل التوضيحي» لكل جلسة.</div><div id="recbox"><div class="card center muted">جاري التحميل...</div></div>';
  $('recNew').onclick=recNew;
  $('main').onclick=function(ev){
    var pz=ev.target.closest('[data-recpause]');
    if(pz){recPause(pz.getAttribute('data-recpause'),pz.getAttribute('data-to')==='1');return;}
    var oz=ev.target.closest('[data-recops]');
    if(oz){recOps(oz.getAttribute('data-recops'),oz.getAttribute('data-to')==='1');return;}
    var dz=ev.target.closest('[data-recdist]');
    if(dz){recDist(dz.getAttribute('data-recdist'),dz.getAttribute('data-to')==='1');return;}
    var cz=ev.target.closest('[data-recchan]');
    if(cz){recChan(cz.getAttribute('data-recchan'),cz.getAttribute('data-chid'));return;}
    var d=ev.target.closest('[data-recdel]');
    if(d){recDel(d.getAttribute('data-recdel'),d.getAttribute('data-main')==='1');return;}
    var l=ev.target.closest('[data-reclive]');
    if(l)recLive(l.getAttribute('data-reclive'),l.getAttribute('data-chn'));
  };
  await recLoad();
  clearInterval(S.timer);
  S.timer=setInterval(function(){if(S.page==='rec'&&!$('ov')&&!$('lvroom'))recLoad();},3000);
}
async function recLoad(){
  try{
    var j=await api('/api/rec/bots');if(S.page!=='rec')return;
    var lvs=[];try{lvs=(await api('/api/rec/live')).sessions||[];}catch(e){}
    var h=j.bots.map(function(b){
      var ls=null;
      if(b.status==='recording'&&b.sid){
        ls=lvs.filter(function(x){return x.sid===b.sid;})[0]||{sid:b.sid,chId:b.chId,chName:b.chName};
      }else if(b.status==='recording'){
        var mt=lvs.filter(function(x){return (b.chId&&x.chId&&String(b.chId)===String(x.chId))||(b.chName&&x.chName&&b.chName===x.chName);});
        ls=mt.length?mt[0]:(lvs.length===1?lvs[0]:null);
      }
      var main=b.id==='main',paused=b.status==='paused';
      var st=REC_ST[b.status]||b.status;
      if(b.status==='recording'&&b.users!=null)st+=' ('+b.users+')';
      var title=main?'🤖 البوت الأساسي'+(b.botTag?' — '+esc(b.botTag):''):'🤖 '+esc(b.botTag||b.id);
      var kind=main?(b.isDefault?'الروم الافتراضي':'روم مختار من الموقع'):'بوت بتوكن';
      return '<div class="card'+(ls?' clk':'')+'"'+(ls?' data-reclive="'+esc(ls.sid)+'" data-chn="'+esc(b.chName||ls.chName||'')+'"':'')+'><div class="bot">'+(b.avatar?'<img src="'+esc(b.avatar)+'" alt="">':'')
        +'<div style="flex:1;min-width:200px"><div class="log-title">'+title+' <span class="badge low">'+kind+'</span>'+(b.ops?' <span class="badge low">📻 مركز عمليات</span>':(b.pinned?' <span class="badge low">📌 خارج التوزيع</span>':''))+'</div>'
        +'<div class="log-meta">🎙️ الروم: '+(b.chName?esc(b.chName):'<span class="muted">غير موجود</span>')+'</div>'
        +'<div class="log-meta">'+st+'</div>'
        +(b.error?'<div class="log-meta" style="color:#f87171">'+esc(b.error)+'</div>':'')
        +(b.createdBy?'<div class="log-meta">👤 أنشأه: '+esc(b.createdBy)+'</div>':'')
        +(ls?'<div class="log-meta" style="color:#f87171">🔴 يسجّل الحين — اضغط على البوت للاستماع المباشر</div>':'')+'</div>'
        +(ls?'<button class="btn sm" data-reclive="'+esc(ls.sid)+'" data-chn="'+esc(b.chName||ls.chName||'')+'">🎧 استمع مباشر</button>':'')
        +(b.ops?'':'<button class="btn sm gray" data-recpause="'+esc(b.id)+'" data-to="'+(paused?'0':'1')+'">'+(paused?'▶️ تشغيل':'⏸️ إيقاف')+'</button>')
        +(b.ops?'':'<button class="btn sm gray" data-recdist="'+esc(b.id)+'" data-to="'+(b.pinned?'1':'0')+'">🔀 التوزيع: '+(b.pinned?'مطفي':'شغّال')+'</button>')
        +'<button class="btn sm'+(b.ops?'':' gray')+'" data-recops="'+esc(b.id)+'" data-to="'+(b.ops?'0':'1')+'">📻 بوت مركز العمليات: '+(b.ops?'شغّال':'مطفي')+'</button>'
        +'<button class="btn sm" data-recchan="'+esc(b.id)+'" data-chid="'+esc(b.chId||'')+'">🎙️ تعيين شات محدد</button>'
        +((main&&b.isDefault)?'':'<button class="btn sm danger" data-recdel="'+esc(b.id)+'" data-main="'+(main?'1':'0')+'">'+(main?'↩️ رجّعه للافتراضي':'🗑️ حذف')+'</button>')
        +'</div></div>';
    }).join('');
    $('recbox').innerHTML=h||'<div class="card center muted">ما فيه بوتات</div>';
  }catch(e){if(S.page==='rec'&&$('recbox')&&!$('recbox').querySelector('.card .bot'))$('recbox').innerHTML='<div class="card center muted">'+esc(e.message)+'</div>';}
}
function recPause(id,to){
  api('/api/rec/'+id+'/pause',{method:'POST',body:JSON.stringify({paused:to})})
    .then(function(){toast(to?'تم الإيقاف — ما راح يسجّل':'تم التشغيل');if(S.page==='rec')recLoad();})
    .catch(function(e){toast(e.message);});
}
function recOps(id,on){
  if(on){modal('<h3 style="color:#60a5fa">📻 بوت مركز العمليات</h3><div class="muted" style="font-size:13px;line-height:1.8">هذا البوت يطلع من التسجيل ويصير مركز العمليات الذكي في الروم المعيّن له: يسمع كل عسكري، يرد على الإشارة والبلاغات، ويمنع مقاطعة البلاغات. عند دخول أحد يقول «دخل إلى التردد العسكري» ثم اسمه فقط، بدون ترحيب خاص. أي بوت ثاني كان مركز عمليات يرجع يسجّل عادي.</div><div class="row" style="justify-content:flex-start;gap:8px;margin-top:16px"><button class="btn" id="recOpsGo">تفعيل</button><button class="btn gray" onclick="closeModal()">إلغاء</button></div>');
    $('recOpsGo').onclick=function(){var btn=this;btn.disabled=true;btn.textContent='جاري التنفيذ...';recOpsSend(id,true,function(){closeModal();},function(){btn.disabled=false;btn.textContent='تفعيل';});};
    return;}
  recOpsSend(id,false);
}
function recOpsSend(id,on,okCb,errCb){
  api('/api/rec/'+id+'/ops',{method:'POST',body:JSON.stringify({on:on})})
    .then(function(){if(okCb)okCb();toast(on?'تم — البوت صار مركز العمليات الذكي':'تم — البوت رجع يسجّل عادي');if(S.page==='rec')recLoad();})
    .catch(function(e){toast(e.message);if(errCb)errCb();});
}
function recDist(id,on){
  api('/api/rec/'+id+'/dist',{method:'POST',body:JSON.stringify({on:on})})
    .then(function(){toast(on?'تم — البوت دخل بالتوزيع التلقائي':'تم — البوت ثابت على رومه وخارج التوزيع');if(S.page==='rec')recLoad();})
    .catch(function(e){toast(e.message);});
}
function recChan(id,cur){
  modal('<h3>تعيين شات محدد</h3><div class="card center muted">جاري تحميل الرومات الصوتية...</div>');
  api('/api/rec/rooms').then(function(j){
    var rooms=j.rooms;
    if(!rooms.length){closeModal();toast('ما فيه رومات صوتية بالسيرفر');return;}
    var opts=rooms.map(function(r){return '<option value="'+esc(r.id)+'"'+(String(r.id)===String(cur)?' selected':'')+'>'+esc(r.icon+' '+r.name+(r.parent?'  ('+r.parent+')':'')+(r.members?'  — '+r.members+' بالروم':''))+'</option>';}).join('');
    var lb='display:block;color:#60a5fa;font-size:13px;margin:12px 0 6px';
    modal('<h3 style="color:#60a5fa">تعيين شات محدد</h3>'
      +'<div class="muted" style="font-size:13px">اختر الروم اللي يسجّله هذا البوت.</div>'
      +'<label style="'+lb+'">الروم</label><select id="recChSel">'+opts+'</select>'
      +'<div class="row" style="justify-content:flex-start;gap:8px;margin-top:16px"><button class="btn" id="recChGo">تعيين</button><button class="btn gray" onclick="closeModal()">إلغاء</button></div>');
    $('recChGo').onclick=async function(){
      var btn=this;btn.disabled=true;btn.textContent='جاري التنفيذ...';
      try{
        var r=await api('/api/rec/'+id+'/channel',{method:'POST',body:JSON.stringify({chId:$('recChSel').value})});
        closeModal();toast('تم — البوت يسجّل الحين: '+(r.name||''));
        if(S.page==='rec')recLoad();
      }catch(e){toast(e.message);btn.disabled=false;btn.textContent='تعيين';}
    };
  }).catch(function(e){closeModal();toast(e.message);});
}
function recNew(){
  modal('<h3>إنشاء بوت تسجيل</h3><div class="card center muted">جاري تحميل الرومات الصوتية...</div>');
  api('/api/rec/rooms').then(function(j){
    var rooms=j.rooms;
    if(!rooms.length){closeModal();toast('ما فيه رومات صوتية بالسيرفر');return;}
    var opts=rooms.map(function(r){return '<option value="'+esc(r.id)+'">'+esc(r.icon+' '+r.name+(r.parent?'  ('+r.parent+')':'')+(r.members?'  — '+r.members+' بالروم':''))+'</option>';}).join('');
    var lb='display:block;color:#60a5fa;font-size:13px;margin:12px 0 6px';
    modal('<h3 style="color:#60a5fa">إنشاء بوت تسجيل</h3>'
      +'<div class="muted" style="font-size:13px">اختر الروم اللي يتسجّل. إذا حطيت توكن يشتغل بوت ثاني بالتوكن، وإذا تركته فاضي يسجّله البوت الأساسي.</div>'
      +'<label style="'+lb+'">الروم</label><select id="recRoom">'+opts+'</select>'
      +'<label style="'+lb+'">التوكن (اختياري)</label><input id="recTok" type="password" autocomplete="off" placeholder="توكن البوت">'
      +'<div class="row" style="justify-content:flex-start;gap:8px;margin-top:16px"><button class="btn" id="recGo">تم</button><button class="btn gray" onclick="closeModal()">إلغاء</button></div>');
    $('recGo').onclick=async function(){
      var btn=this,tok=($('recTok').value||'').trim(),mode=tok?'token':'room';
      var body={mode:mode,chId:$('recRoom').value};
      if(tok)body.token=tok;
      btn.disabled=true;btn.textContent='جاري التنفيذ...';
      try{
        var r=await api('/api/rec/create',{method:'POST',body:JSON.stringify(body)});
        closeModal();toast(mode==='room'?'تم — البوت الأساسي يسجّل: '+(r.name||''):'اشتغل البوت'+(r.botTag?' '+r.botTag:'')+' وهو يسجّل: '+(r.name||''));
        if(S.page==='rec')recLoad();
      }catch(e){toast(e.message);btn.disabled=false;btn.textContent='تم';}
    };
  }).catch(function(e){closeModal();toast(e.message);});
}

/* ══ الرومات (لصاحب الصفحة فقط) ══ */
function chTime(t){try{return new Date(t).toLocaleString('ar-SA',{dateStyle:'short',timeStyle:'short'});}catch(e){return '';}}
async function pgChans(){
  S.chOpen=null;
  $('main').innerHTML='<div class="row" style="margin-bottom:10px"><h2 style="margin:0">🗂️ الرومات</h2></div>'
    +'<input id="chQ" placeholder="🔎 ابحث عن روم..." style="margin-bottom:12px"><div id="chbox"><div class="card center muted">جاري التحميل...</div></div>';
  $('chQ').oninput=chDraw;
  try{var j=await api('/api/chans');S.chList=j.channels;chDraw();}
  catch(e){$('chbox').innerHTML='<div class="card center muted">'+esc(e.message)+'</div>';}
}
function chDraw(){
  var q=($('chQ')?$('chQ').value:'').trim().toLowerCase();
  var list=(S.chList||[]).filter(function(c){return !q||c.name.toLowerCase().indexOf(q)>-1||(c.parent||'').toLowerCase().indexOf(q)>-1;});
  var h='',last=null;
  list.forEach(function(c){
    if(c.parent!==last){last=c.parent;h+='<div class="muted" style="font-size:12px;margin:14px 4px 6px">'+(c.parent?'📁 '+esc(c.parent):'بدون قسم')+'</div>';}
    h+='<div class="card clk" data-ch="'+esc(c.id)+'" style="padding:12px 14px"><div class="log-title"><span>'+c.icon+' '+esc(c.name)+'</span></div></div>';
  });
  $('chbox').innerHTML=h||'<div class="card center muted">ما فيه رومات</div>';
  $('chbox').onclick=function(ev){var d=ev.target.closest('[data-ch]');if(d)chOpen(d.getAttribute('data-ch'));};
}
async function chOpen(id){
  var c=(S.chList||[]).filter(function(x){return x.id===id;})[0]||{name:'',icon:'💬'};
  S.chOpen=id;S.chMsgs=[];S.chMore=false;
  $('main').innerHTML='<div class="row" style="margin-bottom:10px"><h2 style="margin:0">'+c.icon+' '+esc(c.name)+'</h2>'
    +'<div class="row" style="gap:8px"><button class="btn gray sm" id="chBack">⬅️ الرجوع</button><button class="btn sm" id="chRef">🔄 تحديث</button><button class="btn danger sm" id="chWipe">🧹 حذف كل الرسائل</button></div></div>'
    +'<div class="muted" id="chCnt" style="font-size:12px;margin-bottom:10px"></div><div id="chmsgs"><div class="card center muted">جاري التحميل...</div></div><div id="chmore" class="center" style="margin:12px 0"></div>';
  $('chBack').onclick=pgChans;
  $('chRef').onclick=function(){chOpen(id);};
  $('chWipe').onclick=function(){chWipe(id,c.name);};
  $('chmsgs').onclick=function(ev){var d=ev.target.closest('[data-delmsg]');if(d)chDelMsg(id,d.getAttribute('data-delmsg'),d);};
  await chLoad(id,false);
}
async function chLoad(id,more){
  try{
    var before=more&&S.chMsgs.length?'?before='+S.chMsgs[S.chMsgs.length-1].id:'';
    var j=await api('/api/chans/'+id+'/messages'+before);
    if(S.chOpen!==id)return;
    S.chMsgs=more?S.chMsgs.concat(j.messages):j.messages;S.chMore=j.more;chDrawMsgs();
  }catch(e){if(S.chOpen===id&&!S.chMsgs.length)$('chmsgs').innerHTML='<div class="card center muted">'+esc(e.message)+'</div>';else toast(e.message);}
}
function chDrawMsgs(){
  var h=S.chMsgs.map(function(m){
    var body=(m.content?'<div style="white-space:pre-wrap;word-break:break-word;font-size:14px;margin-top:4px">'+esc(m.content)+'</div>':'')
      +m.files.map(function(f){return f.img?'<div style="margin-top:6px"><a href="'+esc(f.url)+'" target="_blank" rel="noopener"><img src="'+esc(f.url)+'" alt="" loading="lazy" style="max-width:260px;max-height:200px;border-radius:8px;border:1px solid rgba(255,255,255,0.15)"></a></div>':'<div style="margin-top:6px;font-size:13px">📎 <a href="'+esc(f.url)+'" target="_blank" rel="noopener" style="color:#60a5fa">'+esc(f.name)+'</a></div>';}).join('')
      +m.embeds.map(function(t){return '<div class="muted" style="margin-top:6px;font-size:12px;border-right:3px solid #3b82f6;padding-right:8px">🧾 '+esc(t)+'</div>';}).join('')
      +(!m.content&&!m.files.length&&!m.embeds.length?'<div class="muted" style="font-size:12px;margin-top:4px">'+(m.sys?'(رسالة نظام)':'(بدون نص)')+'</div>':'');
    return '<div class="card" style="padding:10px 14px"><div class="bot" style="align-items:center;gap:10px">'
      +(m.author.avatar?'<img src="'+esc(m.author.avatar)+'" alt="" style="width:34px;height:34px;border-width:1px">':'')
      +'<div style="flex:1;min-width:0"><div style="font-size:13px"><b>'+esc(m.author.tag)+'</b>'+(m.author.bot?' <span class="badge low">بوت</span>':'')+' <span class="muted" style="font-size:11px">'+chTime(m.at)+(m.edited?' • معدّلة':'')+'</span></div>'+body+'</div>'
      +'<button class="btn sm danger" data-delmsg="'+esc(m.id)+'">🗑️</button></div></div>';
  }).join('');
  $('chmsgs').innerHTML=h||'<div class="card center muted">الروم فاضي — ما فيه رسائل</div>';
  $('chCnt').textContent=S.chMsgs.length?'المعروض: '+S.chMsgs.length+' رسالة (الأحدث أول)'+(S.chMore?' — فيه أقدم منها':''):'';
  $('chmore').innerHTML=S.chMore?'<button class="btn" id="chMoreBtn">⬇️ تحميل رسائل أقدم</button>':'';
  if($('chMoreBtn'))$('chMoreBtn').onclick=function(){this.disabled=true;this.textContent='جاري التحميل...';chLoad(S.chOpen,true);};
}
async function chDelMsg(cid,mid,btn){
  if(!(await ask('حذف هذي الرسالة نهائيًا؟')))return;
  btn.disabled=true;
  try{
    await api('/api/chans/'+cid+'/messages/'+mid,{method:'DELETE'});
    S.chMsgs=S.chMsgs.filter(function(m){return m.id!==mid;});
    if(S.chOpen===cid)chDrawMsgs();toast('تم حذف الرسالة');
  }catch(e){toast(e.message);btn.disabled=false;}
}
async function chWipe(cid,name){
  if(!(await ask('حذف كل رسائل «'+name+'»؟\n\nراح ينحذف الروم وينعاد إنشاؤه بنفس الإعدادات والصلاحيات والمكان (بآيدي جديد)، ويكتب البوت فيه: «تم حذف وإعادة هيكلة هذا الروم».\n\nما يمديك ترجّع الرسائل.')))return;
  var b=$('chWipe');if(b){b.disabled=true;b.textContent='جاري التنفيذ...';}
  try{
    var r=await api('/api/chans/'+cid+'/wipe',{method:'POST'});
    toast(r.sent?'تم حذف وإعادة هيكلة الروم':'تم، لكن البوت ما قدر يكتب الرسالة بالروم الجديد');
    pgChans();
  }catch(e){toast(e.message);if(b){b.disabled=false;b.textContent='🧹 حذف كل الرسائل';}}
}

/* ══ تحدث: المايك ← الموقع ← البوت ← الروم ══ */
var TK=null;
var TK_RATE=24000, TK_CHUNK=1440;   // 60ms من الصوت بكل قطعة (أقل تأخير مع حمل معقول)
function tkSet(t){var e=$('tk-st');if(e)e.textContent=t;}
function tkUi(){
  var b=$('tk-btn'),en=$('tk-end');if(!b)return;var bc=b.getAttribute('data-base')||'btn';
  if(!TK){b.disabled=false;b.className=bc;b.textContent='🎤 تحدث';if(en)en.style.display='none';var l=$('tk-lvl');if(l)l.style.width='0';return;}
  if(!TK.send&&!TK.muted){b.disabled=true;b.className=bc+' gray';b.textContent='⏳ جاري الاتصال...';if(en)en.style.display='';return;}
  b.disabled=false;
  if(TK.muted){b.className=bc;b.textContent='🎤 فتح المايك';}
  else{b.className=bc+' danger';b.textContent='🔇 قفل المايك';}
  if(en)en.style.display='';
}
function tkToggle(sid){
  if(!TK){tkStart(sid);return;}
  if(!TK.ready)return;
  TK.muted=!TK.muted;
  TK.send=!TK.muted;
  try{var t=TK.stream&&TK.stream.getAudioTracks()[0];if(t)t.enabled=!TK.muted;}catch(e){}
  if(TK.muted){TK.mutedAt=Date.now();var l=$('tk-lvl');if(l)l.style.width='0';TK.cn=0;}
  tkSet(TK.muted?'🔇 المايك مقفول — البوت لسه داخل الروم، اضغط «فتح المايك» تكمّل':'🟢 المايك مفتوح — تكلّم، اللي بالروم يسمعونك');
  tkUi();
}
function tkPost(me,body,n){
  var seq=me.seq++;
  me.inflight++;
  fetch('/api/rec/talk/'+encodeURIComponent(me.sid)+'/chunk?tid='+me.tid+'&seq='+seq+'&rate='+TK_RATE,{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:body,keepalive:false})
    .then(function(r){if(r.ok){me.fails=0;return;}me.fails++;if(r.status===401||r.status===403)me.fails=99;})
    .catch(function(){me.fails++;})
    .then(function(){me.inflight--;if(me.fails>=15&&TK===me)tkStop('⚠️ انقطع الاتصال بالموقع');else tkFlush(me);});
}
// طابور: ما نرمي أي صوت (كان يسبب تقطيع)، ولو الشبكة تأخرت ندمج القطع بطلب واحد؛ ولو تراكم أكثر من ~0.7ث نحذف الأقدم عشان نظل مباشرين
function tkFlush(me){
  if(me.stop||!me.tid)return;
  while(me.out.length&&me.inflight<4){
    var take=Math.min(me.out.length,6),tot=0,i;
    for(i=0;i<take;i++)tot+=me.out[i].length;
    var all=new Int16Array(tot),o=0;
    for(i=0;i<take;i++){all.set(me.out[i],o);o+=me.out[i].length;}
    me.out.splice(0,take);
    tkPost(me,all.buffer);
  }
}
function tkSend(me,arr){
  if(me.stop||!me.tid)return;
  if(!arr.length){tkPost(me,arr.buffer);return;}   // نبضة «لسه شغّال» وأنت كاتم المايك
  me.out.push(arr);
  if(me.out.length>12)me.out.splice(0,me.out.length-12);
  tkFlush(me);
}
function tkIn(me,f){
  // مستوى الصوت
  var now=Date.now();
  if(now-me.lvlAt>80){
    me.lvlAt=now;var pk=0;for(var k=0;k<f.length;k++){var a=f[k]<0?-f[k]:f[k];if(a>pk)pk=a;}
    var l=$('tk-lvl');if(l)l.style.width=(me.muted?0:Math.min(100,Math.round(pk*140)))+'%';
  }
  if(!me.send)return;
  var ratio=me.inRate/TK_RATE, w=Math.max(1,Math.round(ratio));
  var ib=me.ib;
  if(ib.length){var t=new Float32Array(ib.length+f.length);t.set(ib);t.set(f,ib.length);ib=t;}else ib=f;
  var pos=me.pos;
  while(pos+w<ib.length){
    var i=Math.floor(pos),v=0;
    for(var j=0;j<w;j++)v+=ib[i+j];
    v=(v/w)*32767;
    if(v>32767)v=32767;else if(v<-32768)v=-32768;
    me.chunk[me.cn++]=v;
    if(me.cn>=TK_CHUNK){tkSend(me,me.chunk);me.chunk=new Int16Array(TK_CHUNK);me.cn=0;}
    pos+=ratio;
  }
  var kk=Math.floor(pos);me.ib=ib.slice(kk);me.pos=pos-kk;
}
async function tkStart(sid){
  if(TK)return;
  if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia){toast('المتصفح ما يدعم المايك — لازم الموقع يكون HTTPS');return;}
  var me={sid:sid,tid:null,seq:1,stop:false,ready:false,send:false,muted:false,mutedAt:0,inflight:0,out:[],fails:0,ctx:null,stream:null,src:null,node:null,
    inRate:48000,ib:new Float32Array(0),pos:0,chunk:new Int16Array(TK_CHUNK),cn:0,lvlAt:0,poll:null,ka:null};
  TK=me;tkUi();tkSet('🎤 جاري فتح المايك... اسمح للمتصفح باستخدامه');
  try{
    var stream=await navigator.mediaDevices.getUserMedia({audio:{echoCancellation:true,noiseSuppression:true,autoGainControl:true,channelCount:1,latency:0}});
    if(TK!==me){stream.getTracks().forEach(function(t){t.stop();});return;}
    me.stream=stream;
    var AC=window.AudioContext||window.webkitAudioContext,ctx;
    try{ctx=new AC({sampleRate:48000,latencyHint:'interactive'});}catch(e){try{ctx=new AC({sampleRate:48000});}catch(e2){ctx=new AC();}}
    me.ctx=ctx;me.inRate=ctx.sampleRate;
    try{await ctx.resume();}catch(e){}
    me.src=ctx.createMediaStreamSource(stream);
    var mute=ctx.createGain();mute.gain.value=0;mute.connect(ctx.destination);
    var ok=false;
    if(ctx.audioWorklet&&window.AudioWorkletNode){
      try{
        var code='class P extends AudioWorkletProcessor{process(i){var c=i[0]&&i[0][0];if(c)this.port.postMessage(c.slice(0));return true;}}registerProcessor("tk-p",P);';
        var url=URL.createObjectURL(new Blob([code],{type:'application/javascript'}));
        await ctx.audioWorklet.addModule(url);
        var node=new AudioWorkletNode(ctx,'tk-p',{numberOfInputs:1,numberOfOutputs:1,channelCount:1});
        node.port.onmessage=function(ev){if(TK===me)tkIn(me,ev.data);};
        me.src.connect(node);node.connect(mute);me.node=node;ok=true;
      }catch(e){ok=false;}
    }
    if(!ok){   // متصفحات قديمة
      var sp=ctx.createScriptProcessor(1024,1,1);
      sp.onaudioprocess=function(ev){if(TK===me)tkIn(me,new Float32Array(ev.inputBuffer.getChannelData(0)));};
      me.src.connect(sp);sp.connect(mute);me.node=sp;
    }
    if(TK!==me)return;
    tkSet('⏳ جاري توصيل صوتك بالبوت...');
    var r=await api('/api/rec/talk/'+encodeURIComponent(sid)+'/start',{method:'POST'});
    if(TK!==me)return;
    me.tid=r.tid;
    var t0=Date.now();
    while(TK===me&&Date.now()-t0<12000){
      await new Promise(function(res){setTimeout(res,100);});
      if(TK!==me)return;
      var s=await api('/api/rec/talk/'+encodeURIComponent(sid)+'/state');
      if(s.tid!==me.tid)continue;
      if(s.state==='error'){tkStop('❌ '+(s.msg||'البوت ما قدر يتكلم بالروم'),true);return;}
      if(s.state==='live'){me.ready=true;me.send=true;break;}
    }
    if(TK!==me)return;
    if(!me.ready){tkStop('⚠️ البوت ما رد — تأكد إنه شغّال وإن ملف البوت الجديد (app_8.js) هو اللي على الاستضافة',true);return;}
    tkSet('🟢 المايك مفتوح — تكلّم، اللي بالروم يسمعونك');
    tkUi();
    // نبضة كل ثانية وأنت كاتم المايك (عشان البوت يبقى جاهز) + مراقبة حالة البوت
    me.ka=setInterval(function(){
      if(TK!==me)return;
      if(me.muted){
        tkSend(me,new Int16Array(0));
        if(Date.now()-me.mutedAt>10*60*1000)tkStop('انتهى التحدث (المايك مقفول أكثر من 10 دقايق)');
      }
    },1000);
    me.poll=setInterval(async function(){
      if(TK!==me)return;
      try{
        var s=await api('/api/rec/talk/'+encodeURIComponent(sid)+'/state');
        if(TK===me&&s.tid&&s.tid!==me.tid){tkStop('شخص ثاني بدأ التحدث بدلك',true);return;}
        if(TK===me&&s.tid===me.tid&&(s.state==='off'||s.state==='error'))tkStop(s.state==='error'?'❌ '+(s.msg||'توقف'):'توقف التحدث ('+(s.msg==='session-ended'?'الجلسة انتهت':s.msg==='bot-left'?'البوت طلع من الروم':s.msg==='no-data'?'انقطع الصوت':s.msg||'')+') — اضغط تحدث من جديد',true);
      }catch(e){}
    },2000);
  }catch(e){
    var m=e&&e.name==='NotAllowedError'?'❌ ما أعطيت المتصفح إذن المايك':(e&&e.name==='NotFoundError'?'❌ ما لقيت مايك':'❌ '+(e&&e.message||'فشل فتح المايك'));
    if(TK===me)tkStop(m,true);
  }
}
function tkStop(msg,quiet){
  var me=TK;if(!me)return;
  TK=null;me.stop=true;
  clearInterval(me.ka);clearInterval(me.poll);
  try{if(me.node)me.node.disconnect();}catch(e){}
  try{if(me.src)me.src.disconnect();}catch(e){}
  try{if(me.stream)me.stream.getTracks().forEach(function(t){t.stop();});}catch(e){}
  try{if(me.ctx)me.ctx.close();}catch(e){}
  if(me.tid&&!quiet){
    var u='/api/rec/talk/'+encodeURIComponent(me.sid)+'/stop?tid='+me.tid+'&seq='+(me.seq+1);
    setTimeout(function(){fetch(u,{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:new ArrayBuffer(0),keepalive:true}).catch(function(){});},250);
  }
  tkUi();
  if(msg)tkSet(msg);else tkSet('اضغط «تحدث» وصوتك يطلع من البوت داخل الروم.');
  if(typeof rmTalkEnded==='function')rmTalkEnded();
}
window.addEventListener('beforeunload',function(){
  if(TK&&TK.tid){try{navigator.sendBeacon('/api/rec/talk/'+encodeURIComponent(TK.sid)+'/stop?tid='+TK.tid+'&seq='+(TK.seq+1),new Blob([new Uint8Array(0)],{type:'application/octet-stream'}));}catch(e){}}
});
var LV=null;
/* ⚡ مشغّل البث المباشر: حزم Opus خام ← WebCodecs ← Web Audio (تأخير ~100-150ms بدل ثواني مخزن المتصفح) */
function lvRaw(sid,st,onFail,onOk,onConn){
  var AC=window.AudioContext||window.webkitAudioContext;
  var ctx;try{ctx=new AC({sampleRate:48000,latencyHint:'interactive'});}catch(e){ctx=new AC();}
  var ac=new AbortController(),dead=false,next=0,ts=0,buf=new Uint8Array(0),gotAudio=false,JIT=0.12,lastUnder=0;
  var lastRx=Date.now(),wd=setInterval(function(){if(!dead&&Date.now()-lastRx>9000)fail('stall');},2000);
  try{ctx.resume();}catch(e){}
  var dec=new AudioDecoder({
    output:function(ad){
      if(dead){ad.close();return;}
      var n=ad.numberOfFrames,now=ctx.currentTime;
      if(next>now+JIT+0.7){ad.close();return;}   // تراكم كبير (>0.7ث): نتخطى عشان نلحق الحاضر
      var ch=new Float32Array(n);
      try{ad.copyTo(ch,{planeIndex:0,format:'f32-planar'});}catch(e){ad.close();return;}
      ad.close();
      var ab=ctx.createBuffer(1,n,48000);ab.copyToChannel(ch,0);
      var src=ctx.createBufferSource();src.buffer=ab;src.connect(ctx.destination);
      if(next<now+0.005){   // بداية كلام جديدة أو تأخرت حزمة: نعبّي مخزن تثبيت
        if(gotAudio&&next>now-0.4){JIT=Math.min(0.4,JIT+0.04);lastUnder=now;}   // انقطع وسط الكلام ← نكبّر المخزن تلقائياً
        next=now+JIT;
      }else if(JIT>0.12&&now-lastUnder>20){JIT=Math.max(0.12,JIT-0.02);lastUnder=now;}   // مستقر 20ث ← نصغّره شوي
      src.start(next);next+=n/48000;
      if(!gotAudio){gotAudio=true;onOk();}
    },
    error:function(e){if(!dead)fail('decoder');}
  });
  function fail(why){if(dead)return;api_stop();onFail(why);}
  function api_stop(){dead=true;clearInterval(wd);try{ac.abort();}catch(e){}try{dec.close();}catch(e){}try{ctx.close();}catch(e){}}
  try{dec.configure({codec:'opus',sampleRate:48000,numberOfChannels:1});}catch(e){api_stop();throw e;}
  fetch('/api/rec/live/'+encodeURIComponent(sid)+'/raw?t='+Date.now(),{signal:ac.signal,cache:'no-store',credentials:'same-origin'}).then(function(r){
    if(!r.ok||!r.body)throw new Error('http '+r.status);
    lastRx=Date.now();if(onConn)onConn();
    var rd=r.body.getReader();
    (function pump(){
      rd.read().then(function(x){
        if(dead)return;
        if(x.done){fail('closed');return;}
        lastRx=Date.now();var v=x.value,t=new Uint8Array(buf.length+v.length);t.set(buf);t.set(v,buf.length);buf=t;
        var p=0;
        while(buf.length-p>=2){
          var len=buf[p]|(buf[p+1]<<8);
          if(len===0){p+=2;continue;}
          if(len===65535){api_stop();onFail('ended');return;}
          if(buf.length-p<2+len)break;
          try{dec.decode(new EncodedAudioChunk({type:'key',timestamp:ts,data:buf.slice(p+2,p+2+len)}));}catch(e){}
          ts+=20000;p+=2+len;
        }
        buf=buf.slice(p);
        pump();
      }).catch(function(){if(!dead)fail('read');});
    })();
  }).catch(function(){if(!dead)fail('fetch');});
  return {ctx:ctx,stop:api_stop};
}
function lvStop(){
  if(TK)tkStop('');
  if(LV){clearInterval(LV.timer);clearInterval(LV.t2);try{if(LV.raw)LV.raw.stop();}catch(e){}try{LV.a.pause();LV.a.removeAttribute('src');LV.a.load();}catch(e){}}
  LV=null;
}
function recLive(sid,name){liveRoom(sid,name);}
function recLiveOld(sid,name){
  lvStop();
  modal('<h3><span class="livedot"></span>استماع مباشر — '+esc(name||'الروم')+'</h3>'
   +'<div class="muted" style="font-size:12px;margin-bottom:8px;line-height:1.8">تسمع اللي يقولونه الحين بتأخير شبه معدوم. إذا ما اشتغل الصوت لحاله اضغط «تشغيل» تحت.</div>'
   +'<div id="lv-st" class="center" style="margin:8px 0;font-weight:700">⏳ جاري الاتصال...</div>'
   +'<audio id="lv-a" controls autoplay style="width:100%"></audio><div class="center" style="margin:6px 0"><button class="btn sm" id="lv-play" style="display:none">▶️ تشغيل الصوت</button></div>'
   +'<div class="row" style="justify-content:center;gap:8px;margin:12px 0 4px"><button class="btn" id="tk-btn">🎤 تحدث</button><button class="btn gray sm" id="tk-end" style="display:none">⏹ إنهاء</button></div>'
   +'<div style="height:6px;background:rgba(255,255,255,.1);border-radius:6px;overflow:hidden;margin:6px 0"><div id="tk-lvl" style="height:100%;width:0;background:#22c55e;transition:width .08s"></div></div>'
   +'<div id="tk-st" class="center muted" style="font-size:12px;line-height:1.8;min-height:20px">اضغط «تحدث» وصوتك يطلع من البوت داخل الروم. الأفضل تستخدم سماعة عشان ما يرجع صوت الروم للمايك.</div>'
   +'<div style="margin:12px 0 4px;font-size:13px;font-weight:700">👥 اللي بالروم الحين</div><div id="lv-who"><div class="muted">...</div></div>'
   +'<div class="row" style="justify-content:center;gap:8px;margin-top:12px"><button class="btn gray sm" id="lv-re">🔄 إعادة الاتصال</button><button class="btn danger sm" onclick="closeModal()">✖ إغلاق</button></div>');
  var a=$('lv-a');
  LV={sid:sid,a:a,timer:null,t2:null,errs:0};
  $('tk-btn').onclick=function(){tkToggle(sid);};
  $('tk-end').onclick=function(){tkStop('تم إنهاء التحدث');};
  var st=function(t){if(!LV||LV.a!==a)return;var e=$('lv-st');if(e)e.textContent=t;};
  var canRaw=!!(window.AudioDecoder&&window.EncodedAudioChunk&&(window.AudioContext||window.webkitAudioContext)&&window.AbortController);
  LV.rawErr=0;
  var startRaw=function(){
    if(!LV||LV.a!==a||$('lv-a')!==a)return;
    try{if(LV.raw)LV.raw.stop();}catch(e){}
    a.style.display='none';
    try{
      LV.raw=lvRaw(sid,st,function(why){
        if(!LV||LV.a!==a)return;
        if(why==='ended'){st('⚫ انتهى البث (الجلسة خلصت)');return;}
        LV.rawErr++;
        if(LV.rawErr<=5){st('⚠️ انقطع البث — جاري إعادة الاتصال...');setTimeout(startRaw,800);}
        else{canRaw=false;a.style.display='';st('⚠️ تعذّر البث السريع — أستخدم الطريقة العادية');conn();}
      },function(){if(!LV||LV.a!==a)return;LV.rawErr=0;st('🔴 مباشر الحين');});
      var chk=function(){var pb=$('lv-play');if(!pb||!LV||!LV.raw)return;pb.style.display=(LV.raw.ctx.state==='running')?'none':'';};
      setTimeout(chk,400);
      var pb=$('lv-play');if(pb)pb.onclick=function(){try{LV.raw.ctx.resume();}catch(e){}setTimeout(chk,300);};
    }catch(e){canRaw=false;a.style.display='';conn();}
  };
  var conn=function(){
    if(canRaw){startRaw();return;}
    try{a.playbackRate=1;}catch(e){}
    a.src='/api/rec/live/'+encodeURIComponent(sid)+'/stream?t='+Date.now();
    var p=a.play();if(p&&p.catch)p.catch(function(){st('اضغط تشغيل ▶️ لبدء الصوت');});
  };
  a.addEventListener('playing',function(){if(LV&&LV.a===a)LV.errs=0;st('🔴 مباشر الحين');});
  a.addEventListener('waiting',function(){st('⏳ يحمّل الصوت...');});
  a.addEventListener('error',function(){
    if(!LV||LV.a!==a)return;
    if(LV.errs<5){LV.errs++;st('⚠️ انقطع البث — جاري إعادة الاتصال...');setTimeout(function(){if(LV&&LV.a===a&&$('lv-a')===a)conn();},1500);}
    else st('⚠️ انقطع البث — اضغط إعادة الاتصال');
  });
  a.addEventListener('ended',function(){st('⚫ انتهى البث (الجلسة خلصت أو انقطع الاتصال)');});
  $('lv-re').onclick=function(){if(LV)LV.errs=0;conn();};
  // لو تراكم صوت قدّام (بسبب تأخير القطع) نسرّع التشغيل شوي لين نلحق الحاضر — بدون ما نتخطى أي كلام
  LV.t2=setInterval(function(){
    if(!LV||LV.a!==a||a.paused)return;
    try{
      var bf=a.buffered;if(!bf||!bf.length)return;
      var d=bf.end(bf.length-1)-a.currentTime,r=a.playbackRate;
      if(d>4)r=1.5;else if(d>2.5)r=1.3;else if(d>1.5)r=1.15;else if(d<0.7)r=1;
      if(r!==a.playbackRate)a.playbackRate=r;
    }catch(e){}
  },400);
  conn();
  var poll=async function(){
    if(!LV||LV.sid!==sid)return;
    if(!$('lv-a')){lvStop();return;}
    try{
      var j=await api('/api/rec/live/'+encodeURIComponent(sid)+'/info');
      var w=$('lv-who');if(!w)return;
      w.innerHTML=j.people.length?j.people.map(function(p){return '<div class="lvp'+(p.speaking?' sp':'')+'">'+(p.avatar?'<img src="'+esc(p.avatar)+'" alt="">':'')+'<span style="flex:1">'+esc(p.name)+'</span>'+(p.speaking?'<span>🎤 يتكلم</span>':'')+'</div>';}).join(''):'<div class="muted">ما فيه أحد بالروم</div>';
      if(j.ended)st('⚫ انتهت هذي الجلسة');
    }catch(e){}
  };
  poll();
  LV.timer=setInterval(poll,2500);
}
async function recDel(id,isMain){
  if(!(await ask(isMain?'ترجّع البوت الأساسي لروم التسجيل الافتراضي؟':'تحذف بوت التسجيل هذا؟ راح يطلع من الروم ويتوقف (التسجيلات القديمة تبقى).')))return;
  try{await api('/api/rec/'+encodeURIComponent(id),{method:'DELETE'});toast(isMain?'تم الإرجاع':'تم الحذف');recLoad();}catch(e){toast(e.message);}
}



/* ══ التسجيلات المباشرة (للجميع — بدون بوت) ══ */
var RM=null;
function lvAgo(t){var m=Math.max(0,Math.round((Date.now()-t)/60000));if(m<1)return 'بدأ الحين';if(m<60)return 'من '+m+' دقيقة';var h=Math.floor(m/60);return 'من '+h+' ساعة'+(m%60?' و'+(m%60)+' دقيقة':'');}
async function pgLive(){
  $('main').innerHTML='<h2 style="margin-bottom:6px">🔴 التسجيلات المباشرة</h2><div class="muted" style="font-size:12px;margin-bottom:10px">اضغط «تسجيل صوت وصورة» عشان تدخل الروم وتشوف مين يتكلم.</div><div id="livebox"><div class="card center muted">جاري التحميل...</div></div>';
  $('main').onclick=function(ev){
    var l=ev.target.closest('[data-rmsid]');
    if(l){liveRoom(l.getAttribute('data-rmsid'),l.getAttribute('data-rmn'));return;}
    var v=ev.target.closest('[data-vrsid]');
    if(v)vrOpen(v.getAttribute('data-vrsid'));
  };
  await liveLoad();
  clearInterval(S.timer);
  S.timer=setInterval(function(){if(S.page==='live'&&!$('lvroom')&&!$('vrroom')&&!$('ov'))liveLoad();},5000);
}
function lvWhen(t){try{return new Date(t).toLocaleString('ar-SA',{dateStyle:'short',timeStyle:'short'});}catch(e){return '';}}
async function liveLoad(){
  try{
    var j=await api('/api/rec/sessions');if(S.page!=='live'||!$('livebox'))return;
    $('livebox').innerHTML=(j.sessions||[]).map(function(x){
      var att=x.live?'data-rmsid="'+esc(x.sid)+'" data-rmn="'+esc(x.chName||'')+'"':'data-vrsid="'+esc(x.sid)+'"';
      var meta=x.live?'<div class="log-meta" style="color:#f87171"><span class="livedot"></span>مباشر الحين • '+lvAgo(x.startedAt)+' • 👥 '+x.users+'</div>'
        :'<div class="log-meta">⚫ انتهى • 🕒 '+lvWhen(x.startedAt)+' • 👥 '+x.users+'</div>';
      return '<div class="card"><div class="log-title">🎙️ '+esc(x.chName||'روم صوتي')+'</div>'+meta
        +'<button class="btn rec-wide" '+att+'>🎬 تسجيل صوت وصورة</button></div>';
    }).join('')||'<div class="card center muted">ما فيه تسجيلات حالياً</div>';
  }catch(e){if($('livebox')&&!$('livebox').querySelector('.card .rec-wide'))$('livebox').innerHTML='<div class="card center muted">'+esc(e.message)+'</div>';}
}
function rmCard(p){
  var me=S.meId&&p.uid===S.meId;
  var av=p.avatar?'<img class="rm-av" src="'+esc(p.avatar)+'" alt="">':'<div class="rm-av">'+esc((p.name||'?').trim().charAt(0))+'</div>';
  return '<div class="rm-card'+(p.speaking?' sp':'')+'">'+av+'<div class="rm-name">'+esc(p.name)+(me?' (أنت)':'')+'</div>'
    +(p.speaking?'<div class="rm-mic on">🎤 يتكلم</div>':(p.mic==='open'?'<div class="rm-mic open">🎙️ المايك مفتوح</div>':(p.mic==='muted'?'<div class="rm-mic off">🔇 المايك مقفل</div>':'<div class="rm-mic unk">⚪ في الروم</div>')))+'</div>';
}
function rmBar(){
  var b=$('rm-bar');if(!b||!RM)return;
  var exit='<button class="rm-b danger" id="rm-exit">📞 خروج</button>';
  if(!RM.talking){
    b.innerHTML=(S.canTalk?'<button class="rm-b blue" id="rm-talk">🎤 تحدث</button>':'')+exit;
    if(S.canTalk)$('rm-talk').onclick=function(){
      RM.talking=true;rmBar();
      tkSet('🎤 جاري فتح المايك... اسمح للمتصفح باستخدامه');
      tkStart(RM.sid);
      if(!TK){RM.talking=false;rmBar();}
    };
  }else{
    b.innerHTML='<button class="rm-b" id="tk-btn" data-base="rm-b">⏳ جاري الاتصال...</button><button class="rm-b" id="tk-end">⏹️ إنهاء</button>'+exit;
    $('tk-btn').onclick=function(){tkToggle(RM.sid);};
    $('tk-end').onclick=function(){tkStop('تم إنهاء التحدث');};
    tkUi();
  }
  $('rm-exit').onclick=rmExit;
}
function rmTalkEnded(){if(!RM||!$('rm-bar'))return;RM.talking=false;rmBar();}
function rmExit(){
  if(TK)tkStop('');
  lvStop();
  RM=null;
  var o=$('lvroom');if(o)o.remove();
  unlockScroll();
  if(S.page==='live')liveLoad();
}
function liveRoom(sid,name){
  lvStop();
  var old=$('lvroom');if(old)old.remove();
  var o=document.createElement('div');o.id='lvroom';o.className='lvroom';
  o.innerHTML='<div class="rm-top"><div class="rm-title">🎙️ '+esc(name||'الروم')+'</div><div class="rm-live"><span class="livedot"></span><span id="lv-st">⏳ جاري الاتصال...</span></div></div>'
    +'<audio id="lv-a" controls autoplay style="display:none;width:90%;margin:6px auto"></audio>'
    +'<div class="center" style="margin:4px 0"><button class="btn sm" id="lv-play" style="display:none">▶️ تشغيل الصوت</button> <button class="btn gray sm" id="lv-re">🔄 إعادة الاتصال</button></div>'
    +'<div class="rm-body"><div id="lv-who" class="rm-grid"><div class="muted center" style="grid-column:1/-1">...</div></div></div>'
    +'<div class="rm-foot"><div class="rm-lvl"><div id="tk-lvl"></div></div><div id="tk-st" class="rm-st"></div><div class="rm-bar" id="rm-bar"></div></div>';
  document.body.appendChild(o);lockScroll();
  RM={sid:sid,talking:false};
  rmBar();
  tkSet(S.canTalk?'اضغط «تحدث» وصوتك يطلع داخل الروم. الأفضل تستخدم سماعة.':'');
  var a=$('lv-a');
  LV={sid:sid,a:a,timer:null,t2:null,errs:0};
  var st=function(t){if(!LV||LV.a!==a)return;var e=$('lv-st');if(e)e.textContent=t;};
  var canRaw=!!(window.AudioDecoder&&window.EncodedAudioChunk&&(window.AudioContext||window.webkitAudioContext)&&window.AbortController);
  LV.rawErr=0;
  var startRaw=function(){
    if(!LV||LV.a!==a||$('lv-a')!==a)return;
    try{if(LV.raw)LV.raw.stop();}catch(e){}
    a.style.display='none';
    try{
      LV.raw=lvRaw(sid,st,function(why){
        if(!LV||LV.a!==a)return;
        if(why==='ended'){st('⏳ الجلسة انتهت — أنتظر الجلسة الجديدة...');LV.following=true;follow();return;}
        LV.rawErr++;
        if(LV.rawErr<=5){st('⚠️ انقطع البث — جاري إعادة الاتصال...');setTimeout(startRaw,800);}
        else{canRaw=false;a.style.display='';st('⚠️ تعذّر البث السريع — أستخدم الطريقة العادية');conn();}
      },function(){if(!LV||LV.a!==a)return;LV.rawErr=0;st('🔴 مباشر الحين');},function(){if(!LV||LV.a!==a)return;st('🟢 متصل — بانتظار أحد يتكلم');});
      var chk=function(){var pb=$('lv-play');if(!pb||!LV||!LV.raw)return;pb.style.display=(LV.raw.ctx.state==='running')?'none':'';};
      setTimeout(chk,400);
      var pb=$('lv-play');if(pb)pb.onclick=function(){try{LV.raw.ctx.resume();}catch(e){}setTimeout(chk,300);};
    }catch(e){canRaw=false;a.style.display='';conn();}
  };
  var conn=function(){
    if(canRaw){startRaw();return;}
    try{a.playbackRate=1;}catch(e){}
    a.src='/api/rec/live/'+encodeURIComponent(sid)+'/stream?t='+Date.now();
    var p=a.play();if(p&&p.catch)p.catch(function(){st('اضغط تشغيل ▶️ لبدء الصوت');});
  };
  a.addEventListener('playing',function(){if(LV&&LV.a===a)LV.errs=0;st('🔴 مباشر الحين');});
  a.addEventListener('waiting',function(){st('⏳ يحمّل الصوت...');});
  a.addEventListener('error',function(){
    if(!LV||LV.a!==a)return;
    if(LV.errs<5){LV.errs++;st('⚠️ انقطع البث — جاري إعادة الاتصال...');setTimeout(function(){if(LV&&LV.a===a&&$('lv-a')===a)conn();},1500);}
    else st('⚠️ انقطع البث — اضغط إعادة الاتصال');
  });
  a.addEventListener('ended',function(){st('⚫ انتهى البث (الجلسة خلصت أو انقطع الاتصال)');});
  $('lv-re').onclick=function(){if(LV)LV.errs=0;conn();};
  LV.t2=setInterval(function(){
    if(!LV||LV.a!==a||a.paused)return;
    try{
      var bf=a.buffered;if(!bf||!bf.length)return;
      var d=bf.end(bf.length-1)-a.currentTime,r=a.playbackRate;
      if(d>4)r=1.5;else if(d>2.5)r=1.3;else if(d>1.5)r=1.15;else if(d<0.7)r=1;
      if(r!==a.playbackRate)a.playbackRate=r;
    }catch(e){}
  },400);
  var follow=async function(){
    if(!LV||LV.a!==a||LV.fbusy||!LV.chId)return;
    LV.fbusy=true;
    try{
      var l=await api('/api/rec/live');
      var n=(l.sessions||[]).filter(function(x){return x.sid!==sid&&x.chId===LV.chId;})[0];
      if(n&&LV&&LV.a===a){
        if(TK)tkStop('الجلسة تجددت — اضغط «تحدث» من جديد',true);
        sid=n.sid;LV.sid=n.sid;if(RM)RM.sid=n.sid;LV.following=false;LV.rawErr=0;
        st('⏳ جاري الاتصال بالجلسة الجديدة...');
        conn();
      }
    }catch(e){}
    if(LV&&LV.a===a)LV.fbusy=false;
  };
  conn();
  var poll=async function(){
    if(!LV||LV.sid!==sid)return;
    if(!$('lv-a')){lvStop();return;}
    try{
      var j=await api('/api/rec/live/'+encodeURIComponent(sid)+'/info');
      var w=$('lv-who');if(!w)return;
      w.innerHTML=j.people.length?j.people.map(rmCard).join(''):'<div class="muted center" style="grid-column:1/-1;padding:40px 0">ما فيه أحد بالروم</div>';
      if(j.chId)LV.chId=j.chId;
      if(j.ended||LV.following){if(j.ended&&!LV.following)st('⏳ الجلسة انتهت — أنتظر الجلسة الجديدة...');await follow();}
    }catch(e){}
  };
  poll();
  LV.timer=setInterval(poll,1000);
}


/* ══ النافذة الجديدة لتسجيل منتهي (شكل الديسكورد + اختيار من تسمعه + تقديم الوقت) ══ */
function vrRoomOpen(){
  if(!VR)return;
  var s=VR.s,wasPlaying=VR.playing;
  if(!VR.timer){VR.last=Date.now();VR.timer=setInterval(vrTick,100);}
  closeModal();
  var old=$('vrroom');if(old)old.remove();
  var o=document.createElement('div');o.id='vrroom';o.className='lvroom';
  var cards=VR.att.map(function(p){
    var av=(p.stays[0]&&p.stays[0].avatar)?'<img class="rm-av" src="'+esc(p.stays[0].avatar)+'" alt="">':'<div class="rm-av">'+esc((p.name||'?').trim().charAt(0))+'</div>';
    return '<div class="rm-card out" id="vc-'+esc(p.uid)+'" data-vcu="'+esc(p.uid)+'">'+av+'<div class="rm-name">'+esc(p.name)+(S.meId&&p.uid===S.meId?' (أنت)':'')+'</div><div class="rm-mic out" id="vcm-'+esc(p.uid)+'">⚪ خارج الروم</div><div class="rm-pk">🎧 يسمعه ✓</div></div>';
  }).join('')||'<div class="muted center" style="grid-column:1/-1;padding:40px 0">ما فيه أحد بهذا التسجيل</div>';
  o.innerHTML='<div class="rm-top"><div class="rm-title">🎬 '+esc(s.chName||'الروم المسجّل')+'</div>'
    +'<div class="rm-live"><span>⚫ تسجيل منتهي • المدة '+esc(vrDur(VR.span))+'</span><span id="vr-now" style="margin-right:10px;color:#93c5fd"></span></div>'
    +'<div class="rm-clock" id="rp-clock">--</div></div>'
    +'<div class="rm-body"><div class="muted center" style="font-size:12px;margin-bottom:8px">اضغط على بطاقة شخص أو شخصين عشان تسمعهم بس • اللي يتكلم تصير بطاقته زرقاء</div><div class="rm-grid" id="vr-cards">'+cards+'</div></div>'
    +'<div class="rm-foot"><div class="center" style="font-size:12px;color:#94a3b8;direction:ltr"><span id="vr-el">0:00</span> / '+vrMS(VR.span)+'</div>'
    +'<input type="range" class="rm-seek" id="vr-seek" min="0" max="'+VR.span+'" step="100" value="0" oninput="vrDrag(this.value)" onchange="vrCommit(this.value)">'
    +'<div id="vr-listen" class="rm-st"></div>'
    +'<div class="rm-bar"><button class="rm-b" onclick="vrSkip(-10000)">⏪ 10</button><button class="rm-b blue" id="vr-pp" onclick="vrToggle()">▶️ تشغيل</button><button class="rm-b" onclick="vrSkip(10000)">10 ⏩</button><button class="rm-b" id="vr-sp" onclick="vrSpeed()">×'+VR.rate+'</button><button class="rm-b" onclick="vrSelAll()">🔊 الكل</button><button class="rm-b danger" onclick="vrRoomClose()">📞 خروج</button></div></div>';
  o.addEventListener('click',function(ev){var c=ev.target.closest('[data-vcu]');if(c){vrSel(c.getAttribute('data-vcu'));vrRoomPaint();}});
  document.body.appendChild(o);lockScroll();
  vrSelPaint();vrPaint();
  if(s.hasAudio&&!wasPlaying)vrPlay();
}
function vrRoomPaint(){
  if(!VR||!$('vrroom'))return;
  var s=VR.s,T=VR.drag?VR.dragT:VR.T;
  VR.att.forEach(function(p){
    var el=$('vc-'+p.uid);if(!el)return;
    var inn=false,sp=false,i;
    for(i=0;i<p.stays.length;i++){var st=p.stays[i],a=st.start-s.startedAt,b=(st.end||VR.E)-s.startedAt;if(T>=a&&T<=b){inn=true;break;}}
    var iv=VR.iv[p.uid]||[];
    for(i=0;i<iv.length;i++){if(T>=iv[i][0]&&T<=iv[i][1]){sp=true;break;}}
    if(sp)inn=true;
    var pk=!!VR.sel[p.uid]&&s.tracks[p.uid]!==undefined;
    var cls='rm-card'+(sp?' sp':'')+(pk?' pick':'')+(inn?'':' out');
    if(el.className!==cls)el.className=cls;
    var m=$('vcm-'+p.uid);
    if(m){
      var mu=(VR.mv&&VR.mv[p.uid])||[],ms=null,k;
      for(k=0;k<mu.length;k++){if(mu[k][0]<=T)ms=mu[k][1];else break;}
      var txt,mc;
      if(sp){txt='🎤 يتكلم';mc='rm-mic on';}
      else if(!inn){txt='⚪ خارج الروم';mc='rm-mic out';}
      else if(ms===1){txt='🔇 المايك مقفل';mc='rm-mic off';}
      else if(ms===0){txt='🎙️ المايك مفتوح';mc='rm-mic open';}
      else{txt='⚪ في الروم';mc='rm-mic unk';}
      if(m.textContent!==txt)m.textContent=txt;
      if(m.className!==mc)m.className=mc;
    }
  });
}
function vrRoomClose(){
  vrStop();
  var o=$('vrroom');if(o)o.remove();
  unlockScroll();
}

/* ══ نظام الخطر (لصاحب الصفحة فقط) — الزر مخفي، ويظهر/يختفي بالضغط على كلام «الأمن السيبراني» ══ */
function logoTap(){if(!S.danger)return;var b=$('dangerBtn');if(b)b.classList.toggle('show');}
async function openDanger(){
  var inp='width:100%;background:rgba(255,255,255,.06);border:1px solid rgba(239,68,68,.45);border-radius:10px;color:#e2e8f0;padding:10px;font-family:inherit;font-size:14px;box-sizing:border-box';
  modal('<h3 style="color:#fca5a5">خطر</h3>'
   +'<input id="dgT" maxlength="300" value="شخص مشبوه" style="'+inp+'">'
   +'<input id="dgW" maxlength="200" placeholder="الشخص: الاسم / الآيدي (اختياري)" style="'+inp+';margin-top:10px">'
   +'<div class="row" style="justify-content:flex-start;gap:8px;margin-top:14px"><button class="btn danger" id="dgGo">إرسال</button><button class="btn gray" onclick="closeModal()">إلغاء</button></div>');
  $('dgGo').onclick=async function(){
    this.disabled=true;
    try{await api('/api/danger',{method:'POST',body:JSON.stringify({text:($('dgT').value||'').trim(),who:($('dgW').value||'').trim()})});closeModal();toast('انرسل');}
    catch(e){toast(e.message);this.disabled=false;}
  };
}

/* ══ تحديث فوري عند الجميع بعد أي تعديل (بدون ريفرش) ══ */
function liveRefresh(d){
  if(S.page==='logs'){loadEvents(true);return;}
  if(!d||d.src!=='user')return;
  clearTimeout(S.lvT);
  S.lvT=setTimeout(function(){
    if($('ov')||$('dismissed'))return;
    var a=document.activeElement;
    if(a&&(a.tagName==='INPUT'||a.tagName==='TEXTAREA'||a.tagName==='SELECT'))return;
    if(S.ext||S.page==='srv'||S.page==='rec'||S.page==='chans'||S.page==='live'||$('lvroom')||$('vrroom')||(S.page==='perms'&&S.chEdit))return;
    var y=window.pageYOffset||0;
    render();
    setTimeout(function(){window.scrollTo(0,y);},350);
  },700);
}

/* ── تشغيل ── */
(async function(){
  try{
    var me=await api('/api/me');S.presence=me.presence;S.level=me.user.level||'view';S.meId=me.user.id;S.recAdmin=!!me.recAdmin;S.canTalk=!!me.canTalk;S.logDel=!!me.logDel;S.danger=!!me.danger;
    $('uchip').innerHTML='<img src="'+esc(me.user.avatar)+'" alt=""><span>'+esc(me.user.tag)+'</span><a class="btn sm gray" href="/auth/logout">خروج</a>';
    buildNav();render();
    loadNotices();loadTasks();startUI();
    if(me.openOp)openEv(me.openOp);
    if(me.allowInfo)allowConfirm(me.allowInfo);
    try{
      var es=S.es=new EventSource('/api/events/stream');
      es.addEventListener('notice',function(e){try{noticeEnqueue(JSON.parse(e.data));}catch(x){}});
      es.addEventListener('task',function(e){try{var t=JSON.parse(e.data);S.tasks=(S.tasks||[]).filter(function(x){return x.id!==t.id;});if(t.status==='pending')noticeEnqueue(taskPop(t));else S.tasks.push(t);renderTaskBar();}catch(x){}});
      es.addEventListener('taskupd',function(e){try{
        var d=JSON.parse(e.data);
        if(d.ev==='ack'&&d.toAssigner)toast('📋 '+d.targetTag+' استلم المهمة');
        if(d.ev==='cancel'&&d.toTarget)toast('🚫 القيادة ألغت المهمة');
        loadTasks();if($('tk-list'))refreshTaskList();
      }catch(x){}});
      es.addEventListener('changed',function(e){var d=null;try{d=JSON.parse(e.data);}catch(x){}liveRefresh(d);});
      es.addEventListener('dismissed',function(){showDismissed();});
      es.addEventListener('evdeleted',function(e){
        try{
          var d=JSON.parse(e.data);
          S.events=(S.events||[]).filter(function(x){return x._id!==d.id;});
          var el=document.querySelector('.log-item[data-id="'+d.id+'"]');
          if(el&&el.parentNode)el.parentNode.removeChild(el);
        }catch(x){}
      });
      es.addEventListener('access',function(e){
        try{var d=JSON.parse(e.data);
          if(d.level&&d.level!==S.level){S.level=d.level;S.canTalk=!!S.recAdmin||d.level==='full';if(S.page==='members'&&d.level!=='full'&&d.level!=='mgr')S.page='logs';if(S.page==='prof'&&d.level!=='full')S.page='logs';closeModal();buildNav();render();toast(d.level==='full'?'تمت ترقيتك — صارت عندك صلاحية التعديل':d.level==='mgr'?'صرت مسؤول أفراد الأمن السيبراني — انفتحت لك صفحة الأعضاء':'تغيّرت صلاحيتك إلى عرض فقط');if(d.level==='full')loadNotices();}
        }catch(x){}
      });
    }catch(e){}
  }catch(e){}
})();
`;

function appPage() {
    return HEAD(CONFIG.SITE_NAME + " — " + CONFIG.SITE_SUB) + `<body>
<nav>
  <div class="nav-start"><button class="hamburger-btn" onclick="openDrawer()" aria-label="القائمة">☰</button><button class="danger-btn" id="dangerBtn" onclick="openDanger()">🚨 نظام الخطر</button><div class="logo" id="logoTg" onclick="logoTap()">🛡️ ${CONFIG.SITE_NAME}<span class="hide-sm"> — ${CONFIG.SITE_SUB}</span></div><div class="wbar" id="wbar" style="display:none"><button class="wbtn" onclick="openWatch()"><span class="l">👁️ تعيين شخص تحت المراقبة</span><span class="s">👁️ مراقبة</span></button><button class="wbtn inv" onclick="openInvest()"><span class="l">📂 رفع تحقيق على شخص</span><span class="s">📂 تحقيق</span></button></div></div>
  <ul class="nav-links" id="navlinks"></ul>
  <div class="userchip" id="uchip"></div>
</nav>
<div class="dov" id="dov" onclick="closeDrawer()"></div>
<div class="drawer" id="drawer"><div class="dh"><div class="logo">🛡️ ${CONFIG.SITE_NAME}</div><div class="muted" style="font-size:12px;margin-top:2px">${CONFIG.SITE_SUB}</div></div><div id="drawer-items"></div></div>
<div class="wrap" id="main"></div>
<div id="toast"></div>
<script>${CLIENT}</script>
</body></html>`;
}

app.get("/", (req, res) => {
    const op = String(req.query.op || ""), al = String(req.query.allow || "");
    let redir = false;
    if (/^[a-f0-9]{24}$/i.test(op)) { req.session.openOp = op; redir = true; }
    if (/^[a-f0-9]{24}$/i.test(al)) { req.session.openAllow = al; redir = true; }
    if (redir) return req.session.save(() => res.redirect("/"));
    if (req.session.user) return res.send(appPage());
    const mode = req.query.denied ? "denied" : req.query.err ? "err" : "login";
    res.send(loginPage(mode, String(req.query.err || "")));
});
app.get("/healthz", (req, res) => res.send("ok"));

app.use((err, req, res, next) => {
    console.error("❌ خطأ غير متوقع:", err);
    if (res.headersSent) return next(err);
    res.status(500).json({ error: err.message || "صار خطأ غير متوقع" });
});

process.on("unhandledRejection", e => console.error("❌ Unhandled Rejection:", e));
process.on("uncaughtException", e => console.error("❌ Uncaught Exception:", e));

startSiteJobs();
app.listen(CONFIG.PORT, "0.0.0.0", () => console.log("🚀 " + CONFIG.SITE_NAME + " running on port " + CONFIG.PORT));
