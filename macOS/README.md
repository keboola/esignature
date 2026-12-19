# ePodpisy pro macOS

## Stav verze 0.3.1 k 19. 12. 2026

Verze 0.3.1 vynechává webový server a jeho závislost OpenTelemetry z nativního balíčku.
Samostatný webový editor používá opravené opentelemetry-api 1.45.2 (CVE-2026-126360).

**Přímé podepisování z Klíčenky zatím není dokončené.** Uživatel potvrdil úspěšný
podpis přes **Podepsat z P12…** s heslem a Touch ID. Při přímém podpisu Touch ID
prošlo, ale Klíčenka odmítla použití soukromého klíče při volání `SecKeyCreateSignature`
(`errSecAuthFailed`, −25293). Systém zaznamenal `ACL partition mismatch`.
Lokální aplikace má ad hoc podpis a žádná dostupná vývojářská identita při kontrole
neodpovídala týmu v oprávnění klíče. Přístupová práva klíče se nezměnila.
Řetězec certifikátu se samostatně podařilo ověřit přes PostSignum Root QCA 4.

### Co zbývá

- [ ] Zvolit stabilní podpis aplikace a ověřit, jak lze s potvrzením uživatele povolit
  použití konkrétního klíče pouze ePodpisům. Samotné podepsání jinou vývojářskou
  identitou nemusí stačit. Nerozšiřovat přístup na všechny aplikace.
- [ ] Na testovacím PDF s uživatelem ověřit přímý podpis přes Klíčenku a Touch ID
  bez výběru P12 a jeho hesla. Výsledek nezávisle zkontrolovat pomocí `pdfsig`.
- [ ] Zopakovat po restartu a aktualizaci aplikace. Ověřit, že při zamítnutí přístupu
  nebo zrušení Touch ID nevznikne podepsaná kopie. Automatický test s dočasným
  klíčem tuto část nepokrývá.

Samostatný [webový editor v Pythonu](../README.md#run-it) zůstává dostupný přes
`uv run esignature` na <http://127.0.0.1:8501>. Používá FastAPI a PDF.js.
Nativní aplikace má vlastní přibalený Python pro zpracování PDF a webový server nepotřebuje.

## První podpis

1. Otevřete ePodpisy a přetáhněte PDF do okna. Aplikace načte jeho kopii do paměti.
2. Vyberte identitu v Klíčence. Pokud máte pouze P12 nebo PFX, klikněte na **Importovat P12…**.
   Heslo zadáte v systémové aplikaci Klíčenka. Potom v ePodpisech klikněte na **Obnovit**.
   Zkontrolujte jméno a začátek otisku SHA-256. Pro firemní certifikát může být potřeba
   mezilehlá autorita. Při chybě důvěry ověřte řetězec u vydavatele.
   Pro certifikáty PostSignum lze v profilu zvolit **Použít PostSignum Root QCA 4**.
   Tato volba vyžaduje řetězec končící v přibaleném kořeni. Ověření platí jen pro podpis
   v daném profilu a do systémové Klíčenky se žádná autorita nepřidává.
   Soubor [postsignum_qca4_root.cer](https://www.postsignum.cz/files/ca/postsignum_qca4_root.cer)
   pochází od České pošty. Aplikace před použitím porovnává otisk SHA-256 s hodnotou
   [zveřejněnou vydavatelem](https://www.postsignum.cz/certifikaty_autorit.html?step=2).
3. Upravte profil. Změny se ukládají do předvoleb uživatele. Ukládá se název, otisk certifikátu,
   popisek, písmo, barva a volba data. Jméno na podpisu pochází z certifikátu.
4. Najděte stránku, klikněte na místo podpisu a zkontrolujte náhled. Přechodem na jinou stránku
   se poloha zruší. Jeden podpis má 150 × 50 bodů. Limit je 50 MB a 2 000 stran.
5. Vyberte **Podepsat přes Touch ID**, zvolte cestu pro kopii a potvrďte otiskem.
   Klíčenka může samostatně požádat o oprávnění k použití klíče.
   Pro další podpis otevřete uloženou kopii. Původní dokument zůstává v editoru.

## Když Klíčenka nepovolí použití klíče

Úspěšné Touch ID v aplikaci samo o sobě neuděluje oprávnění k soukromému klíči.
Pokud Klíčenka zamítne podpis (například chyba −25293), můžete na macOS 15 a novějším
pro jeden podpis použít **Podepsat z P12…**. Ponechte vybraný odpovídající certifikát
a polohu podpisu. Zvolte výstupní PDF, následně původní P12/PFX a do zabezpečeného pole
v aplikaci zadejte heslo souboru. Podpis vyžaduje nové potvrzení Touch ID.

Aplikace otevře archiv přes SecPKCS12Import s kSecImportToMemoryOnly. Porovná celý certifikát
s certifikátem z profilu. Při neshodě podpis odmítne. Heslo ani klíč neposílá PDF procesu
a neukládá je do profilu nebo na disk. Po operaci uvolní dočasnou identitu. Úplné vymazání
všech kopií z paměti systému nelze zaručit. Tato možnost nemění přístupová práva v Klíčence.

## Rozsah ochrany

- SwiftUI běží bez HTTP serveru. Náhled i příprava podepisovaných dat běží po jednotlivých
  operacích přes roury v procesu s omezením CPU a bez povolené sítě. Soukromý klíč zůstává
  mimo tento proces. Při chybě sandboxu se operace zastaví.
- Před každým podpisem aplikace vyžaduje Touch ID. Tato podmínka platí uvnitř ePodpisů.
  Oprávnění jiných aplikací ke stávajícímu klíči se nemění. Import P12 nezaručuje uložení
  do Secure Enclave. Zdrojový P12 zůstane na disku.
- Aplikace vyžaduje důvěru podle základní politiky X.509 v macOS a kontroluje časovou platnost
  a povolení k podpisu, pokud ho certifikát specifikuje. Volitelná kontrola odvolání vyžaduje
  kladný výsledek od macOS a může předat údaje o certifikátu službám vydavatele.
- Zobrazený čas pochází z Macu. Nativní verze nevkládá důvěryhodné časové razítko.
  Kontrola výsledku ověřuje integritu, podpis a přípustnost změn. Neosvědčuje identitu
  dřívějších podepisujících ani právní kvalifikaci podpisu.
- PDF proces je součástí důvěryhodného kódu pro obsah náhledu i přípravu CMS.
  Aplikace nepřepočítává obsah PDF nezávislým druhým parserem. Izolace nezaručuje shodné
  vykreslení dokumentu v jiných prohlížečích.
- Toto je lokální vývojový build s ad hoc podpisem. Nepoužívá Developer ID ani notarizaci.
  Pravidla sandbox-exec závisí na verzi macOS. Ověřeno na Apple Silicon s macOS 27.3.
  Webový režim dál vyžaduje předání P12 lokálnímu serveru. Nativní aplikace jej nespouští.

## Sestavení z kořene repozitáře

Vyžaduje Xcode, uv a Mac s Touch ID. Při prvním sestavení se stáhne Python a balíčky podle
uv.lock. Výsledný balíček obsahuje vlastní runtime. Při každém sestavení se balíčky synchronizují podle uv.lock.

```sh
bash macOS/build.sh
open .build/ePodpisy.app
```

Jeden integrační test vyžaduje vývojové závislosti projektu v .venv. Používá pouze dočasnou
identitu v paměti, ověřuje odmítnutí nedůvěryhodného certifikátu a následně samostatně testuje
podpis přes SecKey. Nepoužívá uživatelskou Klíčenku ani biometriku.

```sh
.venv/bin/python -m macOS.smoke
pdfsig -nocert .build/signed.pdf
```
