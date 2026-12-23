fw2sbom - 韌體 SBOM 產生器
==========================

使用方法
  1. 把整個 zip 解壓縮(在 zip 上按右鍵,選「解壓縮全部」)。
  2. 雙擊 Start-fw2sbom.bat,瀏覽器會自動開啟。
  3. 把韌體檔案拖進網頁,完成後下載 SBOM 與證據報告。
  用完後關閉黑色視窗即可。不需要安裝任何東西。

如果 Windows 跳出藍色的「Windows 已保護您的電腦」
  這是因為檔案來自網路而且沒有數位簽章。請先核對下載檔的 SHA-256 與
  下載頁上的一致,再按「其他資訊」→「仍要執行」。

您的韌體不會離開這台電腦
  所有分析都在本機記憶體進行,不會上傳,也不會寫入磁碟。

瀏覽器沒有自動開啟
  看黑色視窗裡 "listening on" 後面的網址,貼到瀏覽器即可。

app 資料夾是程式本體,請不要移動或刪除裡面的檔案。
授權條款在 app 資料夾內:LICENSE-fw2sbom.txt(本工具)、
LICENSE.txt(Python)、THIRD-PARTY-NOTICES.txt。


How to use
  1. Extract the whole zip (right-click it, "Extract All").
  2. Double-click Start-fw2sbom.bat. Your browser opens by itself.
  3. Drop a firmware file on the page, then download the SBOM and the
     evidence report.
  Close the black window when you are done. Nothing is installed.

If Windows shows "Windows protected your PC"
  The file came from the internet and is not digitally signed. Check that the
  SHA-256 of your download matches the download page, then choose
  "More info" and "Run anyway".

Your firmware stays on this computer
  Everything is analysed in memory. Nothing is uploaded or written to disk.

The app folder is the program itself; leave its contents where they are.
Licences are in there too.
