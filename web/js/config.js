/* ===== 網站設定（這些都是公開資訊，可以放在網頁裡） ===== */
window.APP_CONFIG = {
  siteName: '凌的萬用pdf編輯器',
  owner: 'wingfeeling',                                   // 經營者
  ownerNote: '此網站為個人經營，回覆較慢請見諒。',
  supportEmail: 'wingfeeling@gmail.com',                  // 客服信箱
  copyright: 'wingfeeling',                               // 頁尾「© 年份 wingfeeling 版權所有」
  // 後端網址。如果後端掛在同一個網域的 /api/*，就留空字串 ''
  apiBase: '',
  // Google 登入的 OAuth 用戶端 ID（結尾是 .apps.googleusercontent.com）。
  // 學校的資訊人員要用這串把網站設成「信任」，學生的學校帳號才能登入。這串本來就是公開的，可以放在網頁上。
  // 在哪裡找：Firebase 主控台 → Authentication → 登入方式 → Google → 網頁 SDK 設定 → 網頁用戶端 ID
  googleClientId: '',
  // 同網域登入（建議打開，iPhone 登入比較穩）：先照 README「iPhone 登入出現 missing initial state」設定好 Google 的重新導向 URI，再改成 true。
  // 沒設定就改 true 的話，Google 登入會出現 redirect_uri_mismatch，所以要先設定再打開
  sameDomainLogin: false,
  // Firebase 主控台 → 專案設定 → 一般 → 你的應用程式 → SDK 設定
  firebase: {
    apiKey: 'AIzaSyAnsN72g5l4VlensGpgwY9R3FFRKKoV1PE',
    authDomain: 'pdf-editor-54ab7.firebaseapp.com',
    projectId: 'pdf-editor-54ab7',
    appId: '1:661653578609:web:a20b46249eae6ab7888cd0'
  }
};
