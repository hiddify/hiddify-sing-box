package soroush

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
)

type rsaPubKey struct {
	fingerprint int64
	n           *big.Int
	e           int64
}

// Soroush Plus MTProto server RSA public keys extracted from web.splus.ir.
var soroushRSAKeys = func() map[int64]rsaPubKey {
	raw := []struct {
		fp uint64
		n  string
	}{
		{1756106365847508527, "24238017039406324398818211100017460853877925248782649032256867755810335814127124174152552731142554114852422558645777814390854384939307234864895464642798398028371542228969164000877103469497598660814243455942166911962275149243241136966793567305207921915048350204489516378689905194216789741874810118898414872745651826381529051462943943060849600549855155618459538046759513047741178572508028156727115094924075836133814760736535296653732158626606889032969597095552163452422289022952141357954550600757285098604619618920582009763141301625135222696080861958446437367103385485660067248268161547714346218480166799291098838822637"},
		{4512654018935143700, "24235260037890616169120794235062262674316024975077366890198797443331519080732755901363433156102098672541115756594495998709831497291855317743857599933614215433431882467805644923653595607403240513727541136547826962095235110116337427731828103883948424780929997236931407307169894268539301307119160296066712383693459066029441762074173759747793039174943183613832584177865789542225605910018410709652462430479960297418110622242830949114847276874797307530921524192744012016471098946454164482843546804965228364603315089956692139144290446684470924997647106858968233924279740471552020606031234618000396222660365264833969144099689"},
		{3954552239731554950, "24232829137928731863019490002272733547385109287748297178609100006065549257095568082915937431578124587337794419409505050329102232313883718364639325401969651389116552838463132089986552293089568181366809408321934732862413729055496124940315094723812534661640494201559990530556774916900223297896209016669206232920888207341821205210891303083904139661142906408868611981611963687788770378695879011402303937435839797563703645760891960964101470680979117200293634538267916988134218179357404908420594084400131979794539094631619249407376814557856095132297201658918486640887798052272377986351953478094540165680281771116997441734993"},
		{3840879616129353640, "24226740003845387526122420383215813313160481817646534954349406594626036763275434691654700873685207371364562560617513084485551764162313690591806956872846659907830643797349274445997728236041847050770194661202868608462800289923910952988537320887544165103060997775840429356973390565265381070029205138105237970981099188549518140588436045472449701138095349921239316849430956077286762827767297232718282160587331191873355577824832392331680272547948467113172934998437902856416395533425838596802424433387992920842347995664806751296809332290342152475668988401357419279530258635231544972387436349151853117346156473906307508757549"},
		{9721673155303707927, "24235887198671065183055559947724015202901578705257391127883023207130325404209944274441623365774400996125245803826674984630558065530801346509332483039911631199004349799404280051072462526587571180814264659704919975908481860485392697091312975059521505252243307029981562770551539328732454274175686423286372017171706172687007694344562256482111767528076194851300510416590635106402450593729914970198599025438375131735218828188369140906636454128309358530468585125463089729781282854480794582223826120006365903044441770824989674440663577903688826372961995342818099867691669681672230707247497372041028959094232101600968274415909"},
		{7327245710266107682, "24233564129976052525074557234863243932690922138106909359656144523154213183753506814850645168001577563855229772321433282956411845640925035870968972803136480518327839574672220874857257522033398020724503795612522966253226642346178003829500572676012295974220897791590693412410598927265125769563882185124360261103470929664258060261189680335028461109077433213486615371932159709849345808113812001115072270346716870722377262463616658269378937324271848255503453424157667443329122247165267772229992577323167042062228644298199963610119085504374702555387623787457423479408655064120078431039033708876830736678360594495005894285717"},
		{7311641324696334512, "24238904092765623654541951735864997636805739769868168409716631959515469207569320832435968810337769651850580018414508646205665007373580374454395606146597849315923870670127753544137087350549900254610551324524604571915228715018530629778298064618268998531793173214036172363025839131060339130881375219446465668205779446789649992083429162676455112627392603665592101688014918149206881529578523272334726996711735101572984859875549951905127125799205155064098291930887529833481849200040487496164143132362127196384113142372423142258452585061291011491812576430380789840081128126636524048534242489396825475946269701146582317743657"},
		{15464897827383281140, "2423438983576138470565271679717017336657998544547539534424161433059429943850469107580344577355847855794131585342505992205915078038838340033772207899835982491234937483746674615871186778241157407494749312061243728246894013561372181054565896774060350526161423175793330060417811373602087642473924903152699084526962003084122770019257828341628895911258497111082997288227423969802006694124056097865579586009887811970745421779208742478290983380470155249386051660163109026242622414835857410865772347395700782467505047710018116085513269754258183457215636895220585118595601980045198520353230574913670029754695062133018757"},
		{15426658999235648867, "2424234389835761384705652716797170173366579985445475395344241614330594299438504691075803445773558478557941315853425059922059150780388383400337722078998359824912349374837466746158711867782411574074947493120612437282468940135613721810545658967740603505261614231757933300604178113736020876424739249031526990845269620030841227700192578283416288959112584971110829972882274239698020066941240560978655795860098878119707454217792087424782909833804701552493860516601631090262426224148357410865772347395700782467505047710018116085513269754258183457215636895220585118595601980045198520353230574913670029754695062133018757"},
		{5249484155803885630, "24241265362203342369326328988460290759229617577623644619423503233932740075020161659571459870131599238665537387406219165949998870768595835314138560518720219669643365406220763480511872529480745144790239904422851448607682345196590211016662588012961680376371675762676332978139225933779099960536287742756092033539932302005664752819588590041459954217936610254734136991222417370010309428640594262604322713225993786279478042930507895472883113560516617327048112388283614781108894590930969640925430277232319453256199767091017235183579120241841848123248729513184343705728200298718504847249596611130093167582769393799885361028241"},
		{13541485698777891424, "24250582346038918253489590685273447797501021440754250552376556841251766168493300467201436977700810867213865077002754295254311264997981306507395212023425442763995925057937373861855081818382878597813104903647701486401235514293882661190390724306994977405565333072540104439523086038432800600883214234200236263214845445582364913787344216841610255185049453059347714444482989937073942074055145452916055812809467822364750111177789684519275729574001771486570693691791685231682148674414389652792950646465738793767111954048363986885331827825877145559966247324980948121305820656101676302232547121578841113489085078177977779644273"},
		{16862300725120269413, "24254000742908910780642772836620313045262355961163729937569619383555249902029716060200419148391019170804222412071963596191785861586891063699072641162488871066133046961090009396955121728733384027955976513502449787476821410788951310882648123274289437430318341855536075267235356097809280385965583038417386084366145339901748119758697655135929934549969707460599883140539174983072516221417031945054555985803873960199525313057600306925514544833040037018227697686306101849187175034825584965708811367071337597817211252921279005367930151150461576976714469449048972877200165293128214220683948771740718174833101709208764642734009"},
		{146161090623767708, "24253495355592939862541792106837927970578028684159052648663928248811410107333457728279277109502147340136333426729884744926183857264572402670419957082851015100418465126428222680133281570470371040523800642216862572710828580502430077960118583163279583538688255309017584970719200470208489986071618868024733969564549249389837986957516912955145904703360486166231033108413849041302009270425608550404235410771038637642469917472911594357670299410706994996555343504517052658790568611125226416060186111837634873507795341827902708071697966649511858963499400578689407839770254246385600914558793037831000053896621164798032464177741"},
	}
	m := make(map[int64]rsaPubKey, len(raw))
	for _, r := range raw {
		n, _ := new(big.Int).SetString(r.n, 10)
		m[int64(r.fp)] = rsaPubKey{fingerprint: int64(r.fp), n: n, e: 65537}
	}
	return m
}()

func aesIGEEncrypt(key, iv, src []byte) ([]byte, error) {
	if len(src)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("ige: input not multiple of block size (%d)", len(src))
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	dst := make([]byte, len(src))
	prevC := make([]byte, aes.BlockSize)
	prevP := make([]byte, aes.BlockSize)
	copy(prevC, iv[:16])
	copy(prevP, iv[16:32])
	var x [16]byte
	for i := 0; i < len(src); i += aes.BlockSize {
		p := src[i : i+16]
		for j := 0; j < 16; j++ {
			x[j] = p[j] ^ prevC[j]
		}
		blk.Encrypt(x[:], x[:])
		c := dst[i : i+16]
		for j := 0; j < 16; j++ {
			c[j] = x[j] ^ prevP[j]
		}
		copy(prevC, c)
		copy(prevP, p)
	}
	return dst, nil
}

func aesIGEDecrypt(key, iv, src []byte) ([]byte, error) {
	if len(src)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("ige: input not multiple of block size (%d)", len(src))
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	dst := make([]byte, len(src))
	prevC := make([]byte, aes.BlockSize)
	prevP := make([]byte, aes.BlockSize)
	copy(prevC, iv[:16])
	copy(prevP, iv[16:32])
	var x [16]byte
	for i := 0; i < len(src); i += aes.BlockSize {
		c := src[i : i+16]
		for j := 0; j < 16; j++ {
			x[j] = c[j] ^ prevP[j]
		}
		blk.Decrypt(x[:], x[:])
		p := dst[i : i+16]
		for j := 0; j < 16; j++ {
			p[j] = x[j] ^ prevC[j]
		}
		copy(prevC, c)
		copy(prevP, p)
	}
	return dst, nil
}

// mtproto2KDF derives AES-256-IGE key and IV for MTProto 2.0 encrypted packets.
func mtproto2KDF(authKey, msgKey []byte, fromClient bool) (key, iv []byte) {
	x := 8
	if fromClient {
		x = 0
	}
	h1 := sha256.New()
	h1.Write(msgKey)
	h1.Write(authKey[x : x+36])
	shaA := h1.Sum(nil)

	h2 := sha256.New()
	h2.Write(authKey[40+x : 40+x+36])
	h2.Write(msgKey)
	shaB := h2.Sum(nil)

	key = make([]byte, 32)
	copy(key[0:8], shaA[0:8])
	copy(key[8:24], shaB[8:24])
	copy(key[24:32], shaA[24:32])

	iv = make([]byte, 32)
	copy(iv[0:8], shaB[0:8])
	copy(iv[8:24], shaA[8:24])
	copy(iv[24:32], shaB[24:32])
	return key, iv
}

func mtproto2MsgKey(authKey, plaintext []byte, fromClient bool) []byte {
	x := 8
	if fromClient {
		x = 0
	}
	h := sha256.New()
	h.Write(authKey[88+x : 88+x+32])
	h.Write(plaintext)
	sum := h.Sum(nil)
	out := make([]byte, 16)
	copy(out, sum[8:24])
	return out
}

// factorPQ factors a 64-bit semiprime pq into (p, q) with p <= q using Pollard's rho.
func factorPQ(pq uint64) (uint64, uint64) {
	if pq%2 == 0 {
		return 2, pq / 2
	}
	n := new(big.Int).SetUint64(pq)
	if n.ProbablyPrime(20) {
		return 1, pq
	}
	y := new(big.Int)
	c := new(big.Int)
	m := big.NewInt(1)
	g := new(big.Int)
	r := new(big.Int)
	q := new(big.Int)
	x := new(big.Int)
	ys := new(big.Int)
	tmp := new(big.Int)

	for seed := int64(1); ; seed++ {
		y.SetInt64(seed)
		c.SetInt64(seed*2 + 1)
		r.SetInt64(1)
		q.SetInt64(1)
		g.SetInt64(1)
		for g.Cmp(big.NewInt(1)) == 0 {
			x.Set(y)
			for i := int64(0); i < r.Int64(); i++ {
				y.Mul(y, y).Add(y, c).Mod(y, n)
			}
			k := int64(0)
			for k < r.Int64() && g.Cmp(big.NewInt(1)) == 0 {
				ys.Set(y)
				lim := r.Int64() - k
				if lim > 128 {
					lim = 128
				}
				for i := int64(0); i < lim; i++ {
					y.Mul(y, y).Add(y, c).Mod(y, n)
					tmp.Sub(x, y).Abs(tmp)
					q.Mul(q, tmp).Mod(q, n)
				}
				g.GCD(nil, nil, q, n)
				k += lim
			}
			r.Lsh(r, 1)
			_ = m
		}
		if g.Cmp(n) == 0 {
			for {
				ys.Mul(ys, ys).Add(ys, c).Mod(ys, n)
				tmp.Sub(x, ys).Abs(tmp)
				g.GCD(nil, nil, tmp, n)
				if g.Cmp(big.NewInt(1)) > 0 {
					break
				}
			}
		}
		if g.Cmp(big.NewInt(1)) > 0 && g.Cmp(n) < 0 {
			p := g.Uint64()
			qVal := pq / p
			if p > qVal {
				return qVal, p
			}
			return p, qVal
		}
	}
}

func bigIntBytesBE(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	i := 0
	for i < len(b)-1 && b[i] == 0 {
		i++
	}
	return b[i:]
}

func generateAuthKey(c *mtConn) (authKey []byte, serverSalt int64, err error) {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])

	var reqPQ tlWriter
	reqPQ.writeUint32(tlReqPQMulti)
	reqPQ.writeRaw(nonce[:])
	resBytes, err := c.sendPlain(reqPQ.bytes())
	if err != nil {
		return nil, 0, fmt.Errorf("req_pq_multi: %w", err)
	}

	rd := newTLReader(resBytes)
	ctor, err := rd.readUint32()
	if err != nil || ctor != tlResPQ {
		return nil, 0, fmt.Errorf("expected resPQ, got 0x%08x (%v)", ctor, err)
	}
	resNonce, err := rd.readRaw(16)
	if err != nil || !bytes.Equal(resNonce, nonce[:]) {
		return nil, 0, fmt.Errorf("resPQ nonce mismatch")
	}
	serverNonce, err := rd.readRaw(16)
	if err != nil {
		return nil, 0, err
	}
	pqBytes, err := rd.readBytes()
	if err != nil || len(pqBytes) > 8 {
		return nil, 0, fmt.Errorf("invalid pq length %d (%v)", len(pqBytes), err)
	}
	var pqPadded [8]byte
	copy(pqPadded[8-len(pqBytes):], pqBytes)
	pq := binary.BigEndian.Uint64(pqPadded[:])

	vecID, err := rd.readUint32()
	if err != nil || vecID != tlVector {
		return nil, 0, fmt.Errorf("expected vector of fingerprints, got 0x%08x", vecID)
	}
	fpCount, err := rd.readInt32()
	if err != nil || fpCount <= 0 {
		return nil, 0, fmt.Errorf("no server public key fingerprints")
	}
	var pub rsaPubKey
	var found bool
	for i := int32(0); i < fpCount; i++ {
		fp, err := rd.readInt64()
		if err != nil {
			return nil, 0, err
		}
		if !found {
			if k, ok := soroushRSAKeys[fp]; ok {
				pub = k
				found = true
			}
		}
	}
	if !found {
		return nil, 0, fmt.Errorf("no matching Soroush RSA public key found")
	}

	p, q := factorPQ(pq)
	pBytes := bigIntBytesBE(p)
	qBytes := bigIntBytesBE(q)

	var newNonce [32]byte
	_, _ = rand.Read(newNonce[:])

	var pqInner tlWriter
	pqInner.writeUint32(tlPQInnerData)
	pqInner.writeBytes(pqBytes)
	pqInner.writeBytes(pBytes)
	pqInner.writeBytes(qBytes)
	pqInner.writeRaw(nonce[:])
	pqInner.writeRaw(serverNonce)
	pqInner.writeRaw(newNonce[:])
	inner := pqInner.bytes()

	hash := sha1.Sum(inner)
	plain := make([]byte, 255)
	copy(plain[:20], hash[:])
	copy(plain[20:], inner)
	if 20+len(inner) < len(plain) {
		_, _ = rand.Read(plain[20+len(inner):])
	}

	m := new(big.Int).SetBytes(plain)
	if m.Cmp(pub.n) >= 0 {
		return nil, 0, fmt.Errorf("rsa plaintext exceeds modulus")
	}
	cInt := new(big.Int).Exp(m, big.NewInt(pub.e), pub.n)
	encRSA := make([]byte, 256)
	cBytes := cInt.Bytes()
	copy(encRSA[256-len(cBytes):], cBytes)

	var reqDH tlWriter
	reqDH.writeUint32(tlReqDHParams)
	reqDH.writeRaw(nonce[:])
	reqDH.writeRaw(serverNonce)
	reqDH.writeBytes(pBytes)
	reqDH.writeBytes(qBytes)
	reqDH.writeInt64(pub.fingerprint)
	reqDH.writeBytes(encRSA)
	dhResBytes, err := c.sendPlain(reqDH.bytes())
	if err != nil {
		return nil, 0, fmt.Errorf("req_DH_params: %w", err)
	}

	dhRd := newTLReader(dhResBytes)
	dhCtor, err := dhRd.readUint32()
	if err != nil || dhCtor != tlServerDHParamsOK {
		return nil, 0, fmt.Errorf("expected server_DH_params_ok, got 0x%08x (%v)", dhCtor, err)
	}
	if rn, err := dhRd.readRaw(16); err != nil || !bytes.Equal(rn, nonce[:]) {
		return nil, 0, fmt.Errorf("server_DH_params nonce mismatch")
	}
	if sn, err := dhRd.readRaw(16); err != nil || !bytes.Equal(sn, serverNonce) {
		return nil, 0, fmt.Errorf("server_DH_params server_nonce mismatch")
	}
	encAnswer, err := dhRd.readBytes()
	if err != nil {
		return nil, 0, err
	}

	tmpAESKey, tmpAESIV := dhTmpKeyIV(newNonce[:], serverNonce)
	decAnswer, err := aesIGEDecrypt(tmpAESKey, tmpAESIV, encAnswer)
	if err != nil {
		return nil, 0, err
	}
	if len(decAnswer) < 24 {
		return nil, 0, fmt.Errorf("server DH answer too short")
	}

	innerRd := newTLReader(decAnswer[20:])
	innerCtor, err := innerRd.readUint32()
	if err != nil || innerCtor != tlServerDHInnerData {
		return nil, 0, fmt.Errorf("expected server_DH_inner_data, got 0x%08x (%v)", innerCtor, err)
	}
	if _, err := innerRd.readRaw(32); err != nil { // nonce + server_nonce
		return nil, 0, err
	}
	g, err := innerRd.readInt32()
	if err != nil || g < 2 {
		return nil, 0, fmt.Errorf("invalid DH g=%d (%v)", g, err)
	}
	dhPrimeBytes, err := innerRd.readBytes()
	if err != nil {
		return nil, 0, err
	}
	gaBytes, err := innerRd.readBytes()
	if err != nil {
		return nil, 0, err
	}
	_, _ = innerRd.readInt32() // server_time

	dhPrime := new(big.Int).SetBytes(dhPrimeBytes)
	ga := new(big.Int).SetBytes(gaBytes)
	if dhPrime.BitLen() < 2048 {
		return nil, 0, fmt.Errorf("DH prime too small: %d bits", dhPrime.BitLen())
	}

	var bRand [256]byte
	_, _ = rand.Read(bRand[:])
	bInt := new(big.Int).SetBytes(bRand[:])
	gbInt := new(big.Int).Exp(big.NewInt(int64(g)), bInt, dhPrime)
	gbBytes := gbInt.Bytes()

	authKeyInt := new(big.Int).Exp(ga, bInt, dhPrime)
	authKey = make([]byte, 256)
	akBytes := authKeyInt.Bytes()
	copy(authKey[256-len(akBytes):], akBytes)

	var clientDHInner tlWriter
	clientDHInner.writeUint32(tlClientDHInnerData)
	clientDHInner.writeRaw(nonce[:])
	clientDHInner.writeRaw(serverNonce)
	clientDHInner.writeInt64(0) // retry_id
	clientDHInner.writeBytes(gbBytes)
	cInner := clientDHInner.bytes()

	cHash := sha1.Sum(cInner)
	padLen := (16 - ((20 + len(cInner)) % 16)) % 16
	cPlain := make([]byte, 20+len(cInner)+padLen)
	copy(cPlain[:20], cHash[:])
	copy(cPlain[20:], cInner)
	if padLen > 0 {
		_, _ = rand.Read(cPlain[20+len(cInner):])
	}
	encClientDH, err := aesIGEEncrypt(tmpAESKey, tmpAESIV, cPlain)
	if err != nil {
		return nil, 0, err
	}

	var setClientDH tlWriter
	setClientDH.writeUint32(tlSetClientDHParams)
	setClientDH.writeRaw(nonce[:])
	setClientDH.writeRaw(serverNonce)
	setClientDH.writeBytes(encClientDH)
	setResBytes, err := c.sendPlain(setClientDH.bytes())
	if err != nil {
		return nil, 0, fmt.Errorf("set_client_DH_params: %w", err)
	}
	setRd := newTLReader(setResBytes)
	setCtor, err := setRd.readUint32()
	if err != nil || setCtor != tlDHGenOK {
		return nil, 0, fmt.Errorf("expected dh_gen_ok, got 0x%08x (%v)", setCtor, err)
	}

	var saltBytes [8]byte
	for i := 0; i < 8; i++ {
		saltBytes[i] = newNonce[i] ^ serverNonce[i]
	}
	serverSalt = int64(binary.LittleEndian.Uint64(saltBytes[:]))
	return authKey, serverSalt, nil
}

func dhTmpKeyIV(newNonce, serverNonce []byte) (key, iv []byte) {
	h1 := sha1.New()
	h1.Write(newNonce)
	h1.Write(serverNonce)
	s1 := h1.Sum(nil)

	h2 := sha1.New()
	h2.Write(serverNonce)
	h2.Write(newNonce)
	s2 := h2.Sum(nil)

	h3 := sha1.New()
	h3.Write(newNonce)
	h3.Write(newNonce)
	s3 := h3.Sum(nil)

	key = make([]byte, 32)
	copy(key[0:20], s1)
	copy(key[20:32], s2[0:12])

	iv = make([]byte, 32)
	copy(iv[0:8], s2[12:20])
	copy(iv[8:28], s3)
	copy(iv[28:32], newNonce[0:4])
	return key, iv
}
