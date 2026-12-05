# 凌的萬用pdf編輯器

經營者：wingfeeling（個人經營）・客服信箱：wingfeeling@gmail.com
## 檔案說明

```
wrangler.toml       ← 要改：Firebase 專案 ID、D1 資料庫 ID、價格、試用次數（改完 Commit 就自動部署）
web/                網頁
  index.html        首頁
  editor.html       PDF 編輯器（改字、加字＋選字體、簽名、印章、轉正、拆分、轉檔）
  admin.html        批次線上簽名管理頁：三種簽名方式（指定人員／多人簽同一份／連署）、共用簽名網址、退回重簽、下載已簽檔
  sign.html         簽名頁：共用網址 ?b=…（登入後帶到自己那份／連署直接簽），舊的個人網址 ?t=… 也能用
  pricing.html      方案與購買
  account.html      我的帳號、試用次數、購買紀錄
  ops.html          管理後台（網址：你的網址/ops.html）：用量總覽、帳號權限（手動開通／停用）、許願池・客服訊息、訂單・退款（只有 OWNER_EMAILS 看得到）
  wish.html         許願池・客服（使用者留言，管理後台回覆）
  privacy.html      隱私權政策範本
  terms.html        服務條款與退款政策範本
  js/config.js      ← 要改：Firebase 網頁設定
worker/
  src/index.js      後端程式（資料表會自動建立）
  schema.sql        資料表結構（參考用，不用手動執行）
```

## ⚠️ Google 登入出現 auth/unauthorized-domain 或登入視窗閃退

這不是程式的問題，是 Firebase 還不認得你網站的網址。設定一次就好：

1. 打開 https://console.firebase.google.com → 選專案 **pdf-editor-54ab7**
2. 左邊「Build／建構」→ **Authentication** → 上方「**設定（Settings）**」→「**授權網域（Authorized domains）**」
3. 按「**新增網域**」，填入網站的網域（**只填網域，不要 https://、不要斜線**），例如：
   - `pdf-editor.你的帳號.workers.dev`（Cloudflare 給的網址，到 Cloudflare 主控台 → Workers 和 Pages → pdf-editor 可以看到）
   - 有自己的網域的話也要加，例如 `pdf.example.com`、`www.pdf.example.com`
4. 存檔後等 1～5 分鐘，重新整理網頁再登入

另外：LINE、Facebook、Instagram 裡面開的網頁不能用 Google 登入（Google 的規定），請使用者改用 Chrome／Safari 開。現在網站會自動提示。

## 祕密（在 Cloudflare 主控台設定，不要放 GitHub）

Workers 和 Pages → pdf-edit → 設定 → 變數和祕密，類型選「祕密」：

- `SHOP_HOOK_SECRET`：總店後台的 hook 密碼（必填）
- （可以不設）`SITE_ADMINS`：管理後台的 Gmail。現在改成寫在 wrangler.toml 的 `OWNER_EMAILS`，已經填好 wingfeeling@gmail.com
- `ECPAY_HASH_KEY`、`ECPAY_HASH_IV`：綠界金鑰

## ⚠️ iPhone 登入出現 missing initial state（2026/11/30 修正）

原因：手機打不開登入彈出視窗時，舊程式會改用「跳轉登入」，可是 iPhone Safari 會把 firebaseapp.com 的暫存資料隔開，跳回來就出現 `Unable to process request due to missing initial state`。

- **已經修好（不用設定）**：不會再自動改用跳轉登入；登入視窗打不開時，會告訴使用者用 Safari 開、或關掉「阻擋彈出式視窗」。Gmail、LINE、Google App 等 App 裡面的瀏覽器也會提示改用 Safari。
- **根治（建議做，約 3 分鐘）**：讓登入頁面走自己的網域，iPhone 就完全不會被擋。
  1. 打開 https://console.cloud.google.com → 上方選專案 **pdf-editor-54ab7** → 「API 和服務」→「憑證」
  2. 「OAuth 2.0 用戶端 ID」裡點 **Web client (auto created by Google Service)**
  3. 「已授權的重新導向 URI」按「新增 URI」，填入：`https://你的網域/__/auth/handler`（例如 `https://pdf-editor.你的帳號.workers.dev/__/auth/handler`；有好幾個網域就每個都加）→ 儲存
  4. 把 `web/js/config.js` 的 `sameDomainLogin: false` 改成 `true` → Commit
  5. ⚠️ 一定要先做完 1～3 再改 4，不然 Google 登入會出現 `redirect_uri_mismatch`。

## 最新變更（2026/12：PDF 轉 Word 不再一頁變兩頁＋開發者學習工具）
- **可編輯模式**：圖片和表格改成固定在 PDF 原本的位置（表格放在看不見框線的文字方塊裡），不佔文字的位置，不會再被邊界擠到下一頁。文字照樣自動排版，上下邊界設成 0，並微調字距讓每一行在跟 PDF 差不多的地方換行。
  - 代價：在 Word 裡加很多字時，文字不會把圖片和表格往下推，可能會疊在一起；表格要點進文字方塊裡才能編輯。
- **開發者學習工具**（`tools/`，不會部署到網站）：
  1. 編輯器網址加 `?wordlab=1` 開啟開發者模式（`?wordlab=0` 關閉，只影響你自己的瀏覽器）。轉 Word 會多下載一份 `.features.json`（單檔轉出 `*-wordlab.zip`）。
  2. 把檔案放進同一個資料夾，拖到 `tools/word-measure.bat`（Windows＋Microsoft Word）。它會用唯讀方式打開每個 Word 檔，記錄每段文字實際排在哪裡、每頁有沒有變成兩頁，存成 `.measure.json`。
  3. 用瀏覽器打開 `tools/word-tune.html`，把所有 `.features.json` 和 `.measure.json` 拖進去，下載 `word-tune.json`。
  4. 上傳到 `web/js/word-tune.json`。網站轉 Word 時會讀它來預估 Word 會多排或少排幾行，和頁面底部要留多少空間。沒有學過時（`version: 0`）就用原本的預設值。
  - 訓練用的檔案只留在你的電腦；網站上只有學出來的幾個數字。`word-tune.json` 放在網站上，任何人都能打開看到這幾個數字。

## 最新變更（2026/12：購買改到 wingfeeling 數位商店結帳）

- 「方案與價格」按「購買」→ 到總店 `wingfeeling-shop` 結帳 → 綠界付款 → 總店呼叫本站 `/api/shop/hook` → 加進階版天數、簽名份數 → 回到「我的帳號」。
- 要設定一個祕密：Cloudflare → Workers 和 Pages → **pdf-edit** → 設定 → 變數和祕密 → 新增「祕密」`SHOP_HOOK_SECRET`，值是總店管理後台 →「服務與商品」→ 凌的萬用pdf編輯器 →「hook 密碼」。
- 總店後台這個服務的 hook 網址：`https://pdf-edit.wingfeeling-storage02.workers.dev/api/shop/hook`；付款完回到：`https://pdf-edit.wingfeeling-storage02.workers.dev/account.html`。
- **價格以總店後台為準**。`wrangler.toml` 的 `PLANS` 只用來顯示方案頁，改價格時兩邊一起改。
- 總店的訂單也會記在本站（訂單編號 W 開頭），「我的帳號」看得到。**退款請在總店後台按「標記已退款」**，總店會通知本站收回。
- 本站自己的綠界付款（`/api/pay/create`）在 `SHOP_URL` 有填時停用；`/api/pay/notify` 保留，讓以前的 ATM 訂單照樣入帳。
- `wrangler.toml` 的 `name` 改成 `pdf-edit`（跟 Cloudflare 上的 Worker 名稱一樣）。

## 最新變更（2026/11/30：免登入簽名網址）

- 「指定人員」和「多人簽同一份」的每份文件，多一個**免登入簽名網址**（`sign.html?o=…`）。拿到網址的人不用登入 Email 就能簽這一份，簽的身分是「現在輪到的那一位」；多人簽時，第 1 位簽好後，同一個網址就換第 2 位簽。
- 簽名的人登入後，在簽名頁上方會看到這個網址和「複製網址」按鈕，可以複製給別人簽（例如家長複製給另一位家長）。
- 管理頁的列表多一欄「免登入網址」（可以複製）；「簽名人名單」的表格、複製整張表、CSV 也多一欄「免登入簽名網址」。已經簽好的不會顯示。
- 拿到網址的人都能簽、也能看到文件，請只傳給要簽的人。
- 連署沒有這個網址（連署要靠登入的 Email 分辨每個人）。
- 資料庫會自動加欄位 `docs.open_token`，舊文件第一次打開時自動補上網址，不用手動執行 SQL。

## 最新變更（2026/11/25：線上簽名改成共用網址＋三種簽名方式）

- 每個批次只有一個共用網址（sign.html?b=…）。打開的人先用 Google 登入（第一次登入就等於註冊），系統依 Email 帶到他要簽的那份；有好幾份會先列出來讓他選。
- 建立批次時選簽名方式：**指定人員**（每份 1 人）、**多人簽同一份**（每份最多 5 人，照順序輪流簽，後面的人看得到前面的簽名）、**連署**（放一份文件，誰登入都能簽，每人一份，可設人數上限）。
- 一律要登入才能簽，拿掉「持有網址就能簽」的選項（舊批次原本的設定不變，已發出的舊網址照樣能用）。
- 份數：多人簽同一份只算 1 份；連署每簽一個人算 1 份（從發起人的份數扣）。
- 退回重簽：多人簽的文件可以選從第幾位開始重簽，前面的人簽好的保留。
- 資料庫會自動加欄位（batches.mode/link/tpl_*/max_signers、docs.signers/cur），不用手動執行 SQL。

## 最新變更（2026/11/24 第二版）

- **改用 R2 存檔案**：`wrangler.toml` 已經綁定貯體 `pdf-edit-db`（綁定名稱 `FILES`）。以前存在 D1 的舊檔案照樣打得開，排程每小時自動搬一批到 R2，不用手動處理。保險上限 `R2_MAX_GB = "50"`。
- **掃描檔文字辨識、Word／Excel／PPT 轉檔：免費版不限次數**（`FREE_QUOTA` 填 0 = 不限）。批次轉檔免費版仍是一次 10 個以內。
- **有簽名才算份數**：上傳時先預留 1 份，學生簽好才算掉；沒簽就刪除、或批次到期自動刪除，預留的份數自動退回。退回重簽不另外算。舊資料會自動升級（已簽過的算已扣，其他的之後刪除會退回）。
- **保存天數**：免費試用 7 天（`FREE_RETAIN_DAYS`）；只買份數最多 180 天（`MAX_RETAIN_DAYS`）；**進階版不限天數**，進階版到期 30 天（`PRO_GRACE_DAYS`）後沒續約才刪除。進階版可以在「批次設定」隨時改成不限或指定日期。
- 管理後台網址：`https://你的網址/ops.html`（只有 `OWNER_EMAILS` 裡的帳號打得開）。

## 第一版的變更（2026/11）

- 修正：登入失敗時不再「閃退」沒反應，會顯示原因（例如網域沒授權、在 LINE 裡開啟）。
- 修正：一次下載多個檔案會被瀏覽器擋掉 → 多個檔案一律打包成一個 ZIP。
- 修正：頁面很大＋高解析度轉圖片時，手機會轉出空白檔 → 自動降低解析度、失敗會顯示原因。
- 新增：**批次轉檔**。轉檔視窗選「批次：一次選很多個 PDF」，或「其他格式轉成 PDF」一次選很多檔案。免費版一次最多 10 個（wrangler.toml 的 `FREE_BATCH_FILES`），超過要進階版。Word／Excel／PPT 每個檔案算一次免費次數。
- 新增：**許願池・客服**（wish.html，參考 ar-pet）。使用者留言、填願意花多少錢；管理後台回覆後，使用者會看到「新回覆」。
- 新增：**管理後台**（ops.html）：手動開通帳號權限（對方還沒登入過也可以，第一次登入時自動開通）、停用／修改、看許願池和客服訊息並回覆、訂單列表和「標記已退款」（會收回該訂單的權限）。
- 網站名稱、經營者、客服信箱、服務條款、隱私權政策都填好了；沒有統一編號、沒有電話。
- 價格調低（見 wrangler.toml 的 `PLANS`）：進階版 1 個月 49 元、1 年 390 元；批次簽名 300 份 190 元、1,000 份＋進階版 1 年 490 元、3,000 份＋進階版 1 年 990 元。

## 退款怎麼做

綠界不會自動幫你判斷要不要退款，要你自己操作：
- **信用卡**：登入綠界廠商後台 → 信用卡收單 → 交易明細，找到這筆訂單按「退款」（或還沒請款時「取消授權」），錢會退回客人的信用卡。已扣的手續費通常不會退還給你。
- **ATM 轉帳**：綠界沒有退款功能，要你自己把錢匯回給客人。
- 退完後到本站「管理後台 → 訂單・退款」按「標記已退款」，系統會收回這筆訂單給的天數和份數。

## 之前的變更

- 編輯器加字、改字時可以選字體：12 種內建字體（思源黑體、思源宋體、霞鶩文楷、芫荽、粉圓等，每台電腦都一樣）、自動偵測電腦裡的常見字體（標楷體、微軟正黑體、新細明體、蘋方等）；Chrome／Edge 可以讀取電腦裡的全部字體，其他瀏覽器可以輸入字體名稱。匯出 PDF 時照畫面上的字體畫進去，對方沒有這個字體也看得到。
- 拿掉群發信件（不再需要 Resend／Brevo）。管理頁改成「姓名・Email・簽名網址」名單，可以複製貼到 Excel／Google 試算表，或下載 CSV，自己用學校信箱、LINE 發出。學生要用名單上的 Email 登入才打得開。
- 改成 GitHub 自動部署：網頁和後端合成一個 Worker，不用 Node、不用 Cloudflare Pages、不用手動建資料表。

## 安全與個資

- 學生要用名單上的 Google 帳號登入才看得到自己的文件，網址被別人點到也打不開。
- 簽名網址是 32 個字的亂碼，猜不到。
- 回傳後由後端鎖定，只有承辦人按「退回重簽」才會解鎖。
- 每個批次都有保存期限，到期自動刪除全部檔案。
- 編輯器的檔案都在使用者的瀏覽器裡處理，不會上傳。
- `DEV_AUTH` 必須維持 `"off"`。
