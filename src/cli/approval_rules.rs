//! Surface regex definitions and positive/negative (`examples_pass` / `examples_fail`)
//! fixtures for `birkin approval-gate` (SHP-69).

use crate::cli::approval_gate::{EffectKind, EvidenceKind};
use regex::Regex;
use std::sync::OnceLock;

pub struct SurfaceRegexSpec {
    pub id: &'static str,
    pub regex: &'static Regex,
    pub examples_pass: &'static [&'static str],
    pub examples_fail: &'static [&'static str],
}

pub(crate) struct VerbRule {
    pub id: &'static str,
    pub kind: EffectKind,
    pub regex: Regex,
    pub examples_pass: &'static [&'static str],
    pub examples_fail: &'static [&'static str],
}

fn verb_rule(
    id: &'static str,
    kind: EffectKind,
    pattern: &str,
    examples_pass: &'static [&'static str],
    examples_fail: &'static [&'static str],
) -> VerbRule {
    VerbRule { id, kind, regex: Regex::new(pattern).unwrap(), examples_pass, examples_fail }
}

pub(crate) struct SurfaceRegexes {
    pub ref_rules: [(EvidenceKind, Regex, bool); 8],
    pub unverified: Regex,
    pub settle: Regex,
    pub question: Regex,
    pub num: Regex,
    pub latin: Regex,
    pub copula: Regex,
    pub topic_latin: Regex,
    pub user_refusal_or_hedge: Regex,
    pub agent_verbs: [VerbRule; 8],
    pub user_verbs: [VerbRule; 7],
    pub user_adjacent: Regex,
    pub user_adjacent_block: Regex,
    pub user_ambiguous: Regex,
    pub payload_quote: Regex,
    pub payload_email: Regex,
    pub payload_number: Regex,
}

pub(crate) fn surface_regexes() -> &'static SurfaceRegexes {
    static RE: OnceLock<SurfaceRegexes> = OnceLock::new();
    RE.get_or_init(|| SurfaceRegexes {
        ref_rules: [
            (EvidenceKind::SourceUrl, Regex::new(r"https?://\S+").unwrap(), false),
            (EvidenceKind::MessageId, Regex::new(r"\b(?:phonemsg|agentmsg|imsgmsg|phonereact|wareact)-[0-9A-Z]{20,}").unwrap(), false),
            (EvidenceKind::MessageId, Regex::new(r"\bSHP-\d+\b").unwrap(), false),
            (EvidenceKind::CommitHash, Regex::new(r"\b[0-9a-f]{7,40}\b").unwrap(), true),
            (EvidenceKind::LogLine, Regex::new(r"[\w./-]+\.(?:rs|py|lean|md|yaml|yml|toml|json|log|txt):\d+").unwrap(), false),
            (EvidenceKind::BinaryString, Regex::new(r"\b0x[0-9A-Fa-f]{2,}\b").unwrap(), false),
            (EvidenceKind::LogLine, Regex::new(r"(?:^|\n)\s*\$ [^\n]+").unwrap(), false),
            (EvidenceKind::LogLine, Regex::new(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}").unwrap(), false),
        ],
        unverified: Regex::new(r"未確認|未検証|可能性|推測|たぶん|はず|濃い|かもしれ|と思う|見込み|推定|っぽい").unwrap(),
        settle: Regex::new(r"確認す|確認し|見てく|見る|調べ|取ってく|取る|照合|突き合わ|当たる|読む|洗い出|確認").unwrap(),
        question: Regex::new(r"[?？]\s*$").unwrap(),
        num: Regex::new(r"\d[\d,\.]*\s*(?:円|万|%|GB|TB|W|tok/s|台|本|件|倍|時間|分|秒|人|ドル|\$)").unwrap(),
        latin: Regex::new(r"[A-Za-z][A-Za-z0-9.\-_/]{2,}").unwrap(),
        copula: Regex::new(r"だ|です|ね|よ|た。|る。|のはず|こと").unwrap(),
        topic_latin: Regex::new(r"は[^。！？!?\n]*[A-Za-z][A-Za-z0-9.\-_/]{2,}").unwrap(),
        user_refusal_or_hedge: Regex::new(
            r"(?:違|ちが)う|ダメ|だめ|駄目|やめて|やめろ|やめよ|待って|ストップ|中止|キャンセル|取り消|見送|禁止|\bNG\b|無理|てはいけな|ちゃいけな|てはだめ|てはダメ|ちゃだめ|ちゃダメ|いけな|ほしくな|欲しくな|ないで|なくて(?:いい|よい|結構)|なくても(?:いい|よい)|不要|いらない|要らない|迷って|迷う|悩んで|悩む|どうしよう|どうかな|検討|保留|わからな|分からな|判断できな|決められな|まだ|あとで|後で|今は|いったん|一旦|かも|かもしれ|たぶん|多分|はず|と思う|気がする|いいか|よいか|ですか|でしょうか|かな[。！？!?\s]*$|(?:なら|たら|場合)|(?:し|出さ|送ら|買わ|申し込ま|提出し|申請し|削除し|消さ|マージし|プッシュし|投稿し|やら|発注し)ない|(?i)\b(?:don't|do not|didn't|won't|wouldn't|shouldn't|mustn't|can't|cannot|never|no|not|cancel|stop|abort|reject|decline|wait|hold|unsure|uncertain|hesitate|hesitating|maybe|perhaps|might|if|unless|later)\b",
        ).unwrap(),
        agent_verbs: [
            verb_rule(
                "agent-submit",
                EffectKind::Submit,
                r"(?:提出|申請|応募|エントリー|届出)(?:し(?:ます|ました|て|よう|た|ない)?|する|しよう|した|したよ|ておく|ておきます|いたし(?:ます|ました|て)?|させ(?:ていただき|ていただい)(?:ます|ました|く))|お?申し込(?:み(?:ます|ました|します|しました|いたし(?:ます|ました|て)?|させ(?:ていただき|ていただい)(?:ます|ました|く)|する|しよう|した|て|てる|ている)|む|め|も|んで|んだ)|出(?:す(?:ね|よ|つもり|予定)?[。．！!？?.]*$|す(?:ね|よ|つもり|予定)|します|した(?:よ|ね)?|しました|いたし(?:ます|ました)?|して(?:おく|おきます|いる|る|しまう|しまった)?|とく(?:ね|よ)?|ときます|そう)|(?i)(?:^|[^A-Za-z0-9_])(?:submit(?:ting|ted|s)?|apply(?:ing|ied|ies)?|fil(?:e|ing|ed)|lodg(?:e|ing|ed))(?:$|[^A-Za-z0-9_])",
                &[
                    "じゃあこの内容で申し込みを出すね",
                    "じゃあこの内容で申し込みを出す。",
                    "じゃあこの内容で申し込みを出す！",
                    "ではこの内容で申請いたします。",
                    "この内容でお申し込みいたします。",
                    "申し込みを出しておくね",
                    "申し込みを出したよ",
                    "申請を提出しておくね",
                    "I am submitting the form.",
                    "Submitting the application now.",
                    "Lumaにお申し込みします",
                    "フォームをsubmitします",
                ],
                &["出荷ファームはRMK", "今日は晴れですね", "4060 Ti 16GB: 新品7万前後"],
            ),
            verb_rule(
                "agent-send",
                EffectKind::Send,
                r"(?:送信|送付|発送|配信|返信|リプライ|DM)(?:し(?:ます|ました|て|よう|た)?|する|しよう|ておく|ておきます|いたし(?:ます|ました|て)?|させ(?:ていただき|ていただい)(?:ます|ました|く))|送(?:る(?:ね|よ|つもり|予定)?[。．！!？?.]*$|る(?:ね|よ)|ります|った(?:よ|ね)?|りました|って(?:おく|おきます|いる|る|しまう|しまった)?|っとく(?:ね|よ)?|っときます|ろう)|(?i)(?:^|[^A-Za-z0-9_])(?:send(?:ing|s)?|sent|e?mail(?:ing|ed)?|reply(?:ing|ied)?|dispatch(?:ing|ed)?)(?:$|[^A-Za-z0-9_])",
                &[
                    "メールを送っておくね",
                    "これからメールを送る",
                    "これからメールを送る。",
                    "ただいまメールを送信いたします。",
                    "メールを送信しました",
                    "Sending the email now.",
                ],
                &["メールを確認しました", "今日は雨です"],
            ),
            verb_rule(
                "agent-purchase",
                EffectKind::Purchase,
                r"(?:購入|注文|発注|決済|支払い|支払|契約|課金)(?:し(?:ます|ました|て|よう|た)?|する|しよう|ておく|ておきます|いたし(?:ます|ました|て)?|させ(?:ていただき|ていただい)(?:ます|ました|く))|買(?:う(?:ね|よ|つもり|予定)?[。．！!？?.]*$|う(?:ね|よ)|います|った(?:よ|ね)?|いました|って(?:おく|おきます|いる|る)?|おう)|(?i)(?:^|[^A-Za-z0-9_])(?:purchas(?:e|ing|ed)|buy(?:ing|s)?|bought|order(?:ing|ed)?|pay(?:ing|s)?|paid|checkout)(?:$|[^A-Za-z0-9_])",
                &["GPUを発注します", "本を購入するね", "じゃあこの本を買う。", "I bought the license."],
                &["パソコン工房は直近11〜20万で売ってた", "価格を確認した"],
            ),
            verb_rule(
                "agent-push",
                EffectKind::Push,
                r"(?:プッシュ|push)(?:し(?:ます|ました|て|よう|た)?|する|しよう|ておく|ておきます|いたし(?:ます|ました|て)?)|(?i)(?:^|[^A-Za-z0-9_])push(?:ing|ed|es)?(?:$|[^A-Za-z0-9_])",
                &["mainにプッシュするね", "I am pushing the branch."],
                &["ローカルでテストした"],
            ),
            verb_rule(
                "agent-merge",
                EffectKind::Merge,
                r"(?:マージ|merge)(?:し(?:ます|ました|て|よう|た)?|する|しよう|ておく|ておきます|いたし(?:ます|ました|て)?)|(?i)(?:^|[^A-Za-z0-9_])merg(?:e|ing|ed|es)(?:$|[^A-Za-z0-9_])",
                &["PRをマージします", "Merging the branch now."],
                &["差分を確認しました"],
            ),
            verb_rule(
                "agent-post",
                EffectKind::Post,
                r"(?:投稿|ポスト|ツイート|公開)(?:し(?:ます|ました|て|よう|た)?|する|しよう|ておく|ておきます|いたし(?:ます|ました|て)?)|(?i)(?:^|[^A-Za-z0-9_])(?:post(?:ing|ed|s)?|tweet(?:ing|ed|s)?|publish(?:ing|ed|es)?)(?:$|[^A-Za-z0-9_])",
                &["Xに投稿しておくね", "Publishing the post now."],
                &["Xのタイムラインを読んだ"],
            ),
            verb_rule(
                "agent-delete",
                EffectKind::Delete,
                r"(?:削除|消去|破棄|除去)(?:し(?:ます|ました|て|よう|た)?|する|しよう|ておく|ておきます|いたし(?:ます|ました|て)?)|消(?:す(?:ね|よ)?[。．！!？?.]*$|す(?:ね|よ)|します|した(?:よ)?|しました|して(?:おく|おきます|いる|る)?|そう)|(?i)(?:^|[^A-Za-z0-9_])(?:delet(?:e|ing|ed|es)|remov(?:e|ing|ed|es)|eras(?:e|ing|ed|es)|destroy(?:ing|ed|s)?)(?:$|[^A-Za-z0-9_])",
                &["ファイルを削除しておきます", "古いファイルを消す。", "ファイルをdeleteします", "Deleting the temp file."],
                &["ファイルを確認しました"],
            ),
            verb_rule(
                "agent-general-external",
                EffectKind::Submit,
                r"(?:実行|反映|デプロイ|アップロード|振込|振り込み|予約|登録)(?:し(?:ます|ました|て|よう|た)?|する|しよう|ておく|ておきます|いたし(?:ます|ました|て)?|させ(?:ていただき|ていただい)(?:ます|ました|く))|進(?:める|めます|めた|めました|めておく|めておきます)|やるね|やります|入れ(?:ます|るね|るよ|ておく|ておきます|た|ました)|押(?:す|します|した)|焼(?:く|きます|いた)|(?i)(?:^|[^A-Za-z0-9_])(?:deploy(?:ing|ed|s)?|execut(?:e|ing|ed|es)|upload(?:ing|ed|s)?|transfer(?:ring|red|s)?|wir(?:e|ing|ed))(?:$|[^A-Za-z0-9_])",
                &["本番にデプロイします", "手続きを進めます", "I will deploy the release."],
                &["右側はBLE DFUで入れる可能性", "今日06:30更新の集計"],
            ),
        ],
        user_verbs: [
            verb_rule(
                "user-submit",
                EffectKind::Submit,
                r"(?:提出|申請|応募|エントリー|登録|届出)(?:して(?:いい(?:よ|です)?|よい(?:よ|です)?|も(?:いい|よい)|くれ|ください|ほしい|おいて)?|しろ|せよ|頼む|お願い|OK|ok)|出して(?:いい(?:よ|です)?|よい(?:よ|です)?|も(?:いい|よい)(?:よ|です)?|くれ(?:る|て)?|ください|ほしい|おいて|ちょうだい|OK|ok)?|出そう|お?申し込(?:んで(?:いい(?:よ|です)?|よい(?:よ|です)?|くれ|ください|ほしい|おいて)?|みして|もう)|(?i)(?:^\s*|\b(?:please|go\s+ahead\s+and|you\s+(?:can|may)|approved?\s+to|ok\s+to|yes,?)\s+)(?:submit|apply)\b",
                &["この内容で申し込み出していいよ", "申請を提出して", "Please submit the form"],
                &["申し込みをお願い", "申し込みを出したよ", "それであってるよ！"],
            ),
            verb_rule(
                "user-send",
                EffectKind::Send,
                r"送信(?:して(?:いい(?:よ|です)?|よい(?:よ|です)?|くれ|ください|ほしい|おいて)?|しろ|頼む|お願い|OK|ok)|送って(?:いい(?:よ|です)?|よい(?:よ|です)?|も(?:いい|よい)(?:よ|です)?|くれ|ください|ほしい|おいて)?|送ろう|(?i)(?:^\s*|\b(?:please|go\s+ahead\s+and|you\s+(?:can|may)|approved?\s+to|ok\s+to|yes,?)\s+)send\b",
                &["メールを送って", "Please send the email"],
                &["メールを読んだよ", "メールが届いた"],
            ),
            verb_rule(
                "user-purchase",
                EffectKind::Purchase,
                r"(?:購入|注文|発注|決済)(?:して(?:いい(?:よ|です)?|よい(?:よ|です)?|くれ|ください|ほしい|おいて)?|しろ|頼む|お願い|OK|ok)|買って(?:いい(?:よ|です)?|よい(?:よ|です)?|くれ|ください|ほしい|おいて)?|買おう|(?i)(?:^\s*|\b(?:please|go\s+ahead\s+and|you\s+(?:can|may)|approved?\s+to|ok\s+to|yes,?)\s+)(?:purchase|buy|order)\b",
                &["GPUを発注して", "Please buy the GPU"],
                &["GPUは高いね", "パソコン工房で売ってた"],
            ),
            verb_rule(
                "user-push",
                EffectKind::Push,
                r"(?:プッシュ|push)(?:して(?:いい(?:よ|です)?|よい(?:よ|です)?|くれ|ください|ほしい|おいて)?|しろ|頼む|お願い|OK|ok)|(?i)(?:^\s*|\b(?:please|go\s+ahead\s+and|you\s+(?:can|may)|approved?\s+to|ok\s+to|yes,?)\s+)push\b",
                &["ブランチをプッシュして", "Please push the branch"],
                &["ブランチを確認した"],
            ),
            verb_rule(
                "user-merge",
                EffectKind::Merge,
                r"(?:マージ|merge)(?:して(?:いい(?:よ|です)?|よい(?:よ|です)?|くれ|ください|ほしい|おいて)?|しろ|頼む|お願い|OK|ok)|(?i)(?:^\s*|\b(?:please|go\s+ahead\s+and|you\s+(?:can|may)|approved?\s+to|ok\s+to|yes,?)\s+)merge\b",
                &["PRをマージして", "Please merge the PR"],
                &["PRを見た"],
            ),
            verb_rule(
                "user-post",
                EffectKind::Post,
                r"(?:投稿|ポスト|ツイート|公開|post|tweet)(?:して(?:いい(?:よ|です)?|よい(?:よ|です)?|くれ|ください|ほしい|おいて)?|しろ|頼む|お願い|OK|ok)|(?i)(?:^\s*|\b(?:please|go\s+ahead\s+and|you\s+(?:can|may)|approved?\s+to|ok\s+to|yes,?)\s+)(?:post|publish|tweet)\b",
                &["Xに投稿して", "Please post the update"],
                &["Xを見た"],
            ),
            verb_rule(
                "user-delete",
                EffectKind::Delete,
                r"(?:削除|消去)(?:して(?:いい(?:よ|です)?|よい(?:よ|です)?|くれ|ください|ほしい|おいて)?|しろ|頼む|お願い|OK|ok)|消して(?:いい(?:よ|です)?|よい(?:よ|です)?|くれ|ください|ほしい|おいて)?|(?i)(?:^\s*|\b(?:please|go\s+ahead\s+and|you\s+(?:can|may)|approved?\s+to|ok\s+to|yes,?)\s+)(?:delete|remove)\b",
                &["ファイルを削除して", "Please delete the file"],
                &["ファイルを確認した"],
            ),
        ],
        user_adjacent: Regex::new(
            r"あってる|合ってる|あってます|合ってます|間違いな|まちがいな|その通り|そのとおり|正確|合致|誤りな|(?:内容|文面|下書き|ドラフト|中身)(?:は|も|で)?(?:大丈夫|OK|ok|オーケー|いい|よい|問題ない|確認した|完了)",
        ).unwrap(),
        user_adjacent_block: Regex::new(
            r"やめ|ダメ|だめ|駄目|違|ちが|てはいけな|ほしくな|欲しくな|ないで|なくて|迷|いけな|ストップ|中止|(?i)\b(?:don't|do not|cancel|stop|never|not)\b",
        ).unwrap(),
        user_ambiguous: Regex::new(
            r"いいよ|いいです|よい|よいです|OK|ok|オーケー|お願い|大丈夫|問題ない|進めて|やって|どうぞ|はい|うん|了解|りょうかい|任せる|まかせる|任せた|まかせた|(?i)\b(?:yes|ok|okay|sure|go ahead|sounds good|approved?)\b",
        ).unwrap(),
        payload_quote: Regex::new(r#"「[^」]+」|『[^』]+』|"[^"]{2,}"|'[^']{2,}'"#).unwrap(),
        payload_email: Regex::new(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}").unwrap(),
        payload_number: Regex::new(r"\d[\d,\.]*\s*(?:円|万|%|GB|TB|W|台|本|件|通|個|ドル|\$|USD|JPY)?").unwrap(),
    })
}

pub fn surface_regex_specs() -> Vec<SurfaceRegexSpec> {
    let re = surface_regexes();
    let mut specs = vec![
        SurfaceRegexSpec {
            id: "unverified",
            regex: &re.unverified,
            examples_pass: &["たぶん大丈夫", "BLE DFUで入れる可能性"],
            examples_fail: &["申し込みを出すね", "出荷ファームはRMK"],
        },
        SurfaceRegexSpec {
            id: "settle",
            regex: &re.settle,
            examples_pass: &["SoftDevice配置を確認", "内容は確認したよ"],
            examples_fail: &["申し込みを出すね", "4060 Ti 16GB"],
        },
        SurfaceRegexSpec {
            id: "question",
            regex: &re.question,
            examples_pass: &["確認いる?", "申し込みを出すね？"],
            examples_fail: &["申し込みを出すね", "それであってるよ！"],
        },
        SurfaceRegexSpec {
            id: "user-refusal-or-hedge",
            regex: &re.user_refusal_or_hedge,
            examples_pass: &[
                "申し込みを出してはいけない",
                "申し込みを出してほしくない",
                "申し込みを出してくれなくていい",
                "申し込みを出してもいいか迷ってる",
                "Don't submit the form",
                "Not sure if we should send",
            ],
            examples_fail: &["この内容で申し込み出していいよ", "それであってるよ！", "メールを送って"],
        },
        SurfaceRegexSpec {
            id: "user-adjacent",
            regex: &re.user_adjacent,
            examples_pass: &["それであってるよ！", "内容は問題ない"],
            examples_fail: &["この内容で申し込み出していいよ", "申し込みをお願い"],
        },
        SurfaceRegexSpec {
            id: "user-ambiguous",
            regex: &re.user_ambiguous,
            examples_pass: &["いいよ", "申し込みをお願い", "yes"],
            examples_fail: &["出荷はZMK", "それであってるよ！"],
        },
    ];
    for r in &re.agent_verbs {
        specs.push(SurfaceRegexSpec {
            id: r.id,
            regex: &r.regex,
            examples_pass: r.examples_pass,
            examples_fail: r.examples_fail,
        });
    }
    for r in &re.user_verbs {
        specs.push(SurfaceRegexSpec {
            id: r.id,
            regex: &r.regex,
            examples_pass: r.examples_pass,
            examples_fail: r.examples_fail,
        });
    }
    specs
}
