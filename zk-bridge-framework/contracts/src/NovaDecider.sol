// SPDX-License-Identifier: GPL-3.0
pragma solidity >=0.7.0 <0.9.0;

/*
    Sonobe's Nova + CycleFold decider verifier.
    Joint effort by 0xPARC & PSE.

    More details at https://github.com/privacy-scaling-explorations/sonobe
    Usage and design documentation at https://privacy-scaling-explorations.github.io/sonobe-docs/

    Uses the https://github.com/iden3/snarkjs/blob/master/templates/verifier_groth16.sol.ejs
    Groth16 verifier implementation and a KZG10 Solidity template adapted from
    https://github.com/weijiekoh/libkzg.
    Additionally we implement the NovaDecider contract, which combines the
    Groth16 and KZG10 verifiers to verify the zkSNARK proofs coming from
    Nova+CycleFold folding.
*/


/* =============================== */
/* KZG10 verifier methods */
/**
 * @author  Privacy and Scaling Explorations team - pse.dev
 * @dev     Contains utility functions for ops in BN254; in G_1 mostly.
 * @notice  Forked from https://github.com/weijiekoh/libkzg.
 * Among others, a few of the changes we did on this fork were:
 * - Templating the pragma version
 * - Removing type wrappers and use uints instead
 * - Performing changes on arg types
 * - Update some of the `require` statements 
 * - Use the bn254 scalar field instead of checking for overflow on the babyjub prime
 * - In batch checking, we compute auxiliary polynomials and their commitments at the same time.
 */
contract KZG10Verifier {

    // prime of field F_p over which y^2 = x^3 + 3 is defined
    uint256 public constant BN254_PRIME_FIELD =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 public constant BN254_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /**
     * @notice  Performs scalar multiplication in G_1.
     * @param   p  G_1 point to multiply
     * @param   s  Scalar to multiply by
     * @return  r  G_1 point p multiplied by scalar s
     */
    function mulScalar(uint256[2] memory p, uint256 s) internal view returns (uint256[2] memory r) {
        uint256[3] memory input;
        input[0] = p[0];
        input[1] = p[1];
        input[2] = s;
        bool success;
        assembly {
            success := staticcall(sub(gas(), 2000), 7, input, 0x60, r, 0x40)
            switch success
            case 0 { invalid() }
        }
        require(success, "bn254: scalar mul failed");
    }

    /**
     * @notice  Negates a point in G_1.
     * @param   p  G_1 point to negate
     * @return  uint256[2]  G_1 point -p
     */
    function negate(uint256[2] memory p) internal pure returns (uint256[2] memory) {
        if (p[0] == 0 && p[1] == 0) {
            return p;
        }
        return [p[0], BN254_PRIME_FIELD - (p[1] % BN254_PRIME_FIELD)];
    }

    /**
     * @notice  Adds two points in G_1.
     * @param   p1  G_1 point 1
     * @param   p2  G_1 point 2
     * @return  r  G_1 point p1 + p2
     */
    function add(uint256[2] memory p1, uint256[2] memory p2) internal view returns (uint256[2] memory r) {
        bool success;
        uint256[4] memory input = [p1[0], p1[1], p2[0], p2[1]];
        assembly {
            success := staticcall(sub(gas(), 2000), 6, input, 0x80, r, 0x40)
            switch success
            case 0 { invalid() }
        }

        require(success, "bn254: point add failed");
    }

    /**
     * @notice  Computes the pairing check e(p1, p2) * e(p3, p4) == 1
     * @dev     Note that G_2 points a*i + b are encoded as two elements of F_p, (a, b)
     * @param   a_1  G_1 point 1
     * @param   a_2  G_2 point 1
     * @param   b_1  G_1 point 2
     * @param   b_2  G_2 point 2
     * @return  result  true if pairing check is successful
     */
    function pairing(uint256[2] memory a_1, uint256[2][2] memory a_2, uint256[2] memory b_1, uint256[2][2] memory b_2)
        internal
        view
        returns (bool result)
    {
        uint256[12] memory input = [
            a_1[0],
            a_1[1],
            a_2[0][1], // imaginary part first
            a_2[0][0],
            a_2[1][1], // imaginary part first
            a_2[1][0],
            b_1[0],
            b_1[1],
            b_2[0][1], // imaginary part first
            b_2[0][0],
            b_2[1][1], // imaginary part first
            b_2[1][0]
        ];

        uint256[1] memory out;
        bool success;

        assembly {
            success := staticcall(sub(gas(), 2000), 8, input, 0x180, out, 0x20)
            switch success
            case 0 { invalid() }
        }

        require(success, "bn254: pairing failed");

        return out[0] == 1;
    }

    uint256[2] G_1 = [
            21452819769121593672222345333870020437445002754249106931596470905185872861630,
            8044515827816241292656743381356917019272452445417681612699005827425212802305
    ];
    uint256[2][2] G_2 = [
        [
            9816406158108093815584078009512453733404035742991585781659580977848036619623,
            5472519951071598114391238900968183629139135283887060562036817420331919561190
        ],
        [
            2530908685323447195021854468217965623832256249718533244509512679638717557147,
            11387421362183360507676171442668170468808809680033199664819283678551343455663
        ]
    ];
    uint256[2][2] VK = [
        [
            3315245542126816312375012639667577889017075381592069639247071832477257552328,
            10454507982677541749772661008351084635964367734450489018981129804374941983494
        ],
        [
            16559956120558706735333275152337436754768811014911959962754484940661764837979,
            5578299784685871463758820994106196448870371781517487809144571377598507022670
        ]
    ];

    

    /**
     * @notice  Verifies a single point evaluation proof. Function name follows `ark-poly`.
     * @dev     To avoid ops in G_2, we slightly tweak how the verification is done.
     * @param   c  G_1 point commitment to polynomial.
     * @param   pi G_1 point proof.
     * @param   x  Value to prove evaluation of polynomial at.
     * @param   y  Evaluation poly(x).
     * @return  result Indicates if KZG proof is correct.
     */
    function check(uint256[2] calldata c, uint256[2] calldata pi, uint256 x, uint256 y)
        public
        view
        returns (bool result)
    {
        //
        // we want to:
        //      1. avoid gas intensive ops in G2
        //      2. format the pairing check in line with what the evm opcode expects.
        //
        // we can do this by tweaking the KZG check to be:
        //
        //          e(pi, vk - x * g2) = e(c - y * g1, g2) [initial check]
        //          e(pi, vk - x * g2) * e(c - y * g1, g2)^{-1} = 1
        //          e(pi, vk - x * g2) * e(-c + y * g1, g2) = 1 [bilinearity of pairing for all subsequent steps]
        //          e(pi, vk) * e(pi, -x * g2) * e(-c + y * g1, g2) = 1
        //          e(pi, vk) * e(-x * pi, g2) * e(-c + y * g1, g2) = 1
        //          e(pi, vk) * e(x * -pi - c + y * g1, g2) = 1 [done]
        //                        |_   rhs_pairing  _|
        //
        uint256[2] memory rhs_pairing =
            add(mulScalar(negate(pi), x), add(negate(c), mulScalar(G_1, y)));
        return pairing(pi, VK, rhs_pairing, G_2);
    }

    function evalPolyAt(uint256[] memory _coefficients, uint256 _index) public pure returns (uint256) {
        uint256 m = BN254_SCALAR_FIELD;
        uint256 result = 0;
        uint256 powerOfX = 1;

        for (uint256 i = 0; i < _coefficients.length; i++) {
            uint256 coeff = _coefficients[i];
            assembly {
                result := addmod(result, mulmod(powerOfX, coeff, m), m)
                powerOfX := mulmod(powerOfX, _index, m)
            }
        }
        return result;
    }

    
}

/* =============================== */
/* Groth16 verifier methods */
/*
    Copyright 2021 0KIMS association.

    * `solidity-verifiers` added comment
        This file is a template built out of [snarkJS](https://github.com/iden3/snarkjs) groth16 verifier.
        See the original ejs template [here](https://github.com/iden3/snarkjs/blob/master/templates/verifier_groth16.sol.ejs)
    *

    snarkJS is a free software: you can redistribute it and/or modify it
    under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    snarkJS is distributed in the hope that it will be useful, but WITHOUT
    ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public
    License for more details.

    You should have received a copy of the GNU General Public License
    along with snarkJS. If not, see <https://www.gnu.org/licenses/>.
*/

contract Groth16Verifier {
    // Scalar field size
    uint256 constant r    = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // Base field size
    uint256 constant q   = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    // Verification Key data
    uint256 constant alphax  = 18025464021769302519365253971829664452626730861982637699559282633333134736060;
    uint256 constant alphay  = 8122455351477407670746141260631120657655079393807098001365745581595413497238;
    uint256 constant betax1  = 4556250247329670313148713808789147840354398559181678712738386562570769508610;
    uint256 constant betax2  = 1035319671674480825941735143807217232073694864690571832107324550448649444878;
    uint256 constant betay1  = 17265668892947441038037597414990506964011227524563396423371342206330259890398;
    uint256 constant betay2  = 8726691089187916682612061874688855175162801153539731094452181569627075292199;
    uint256 constant gammax1 = 739458907845032656541725283998579057302130310419352931442675902450696380840;
    uint256 constant gammax2 = 4165378776153752949826968850098307879885402862324141672540313153540941870595;
    uint256 constant gammay1 = 7454854294269795239433450694715878934409805962523901878413861129310000815857;
    uint256 constant gammay2 = 12908929772169421261429570740969133321226144611998806062554991622018900221507;
    uint256 constant deltax1 = 16172093671928493087236806261325280582392804626599544318762127204342092737165;
    uint256 constant deltax2 = 13652482500687828414518104460978863053410502053227620474244519348484056892615;
    uint256 constant deltay1 = 5957842501876885515952278487422480680754679814520323928830571374429186565251;
    uint256 constant deltay2 = 19991745347012997040626222508271009620356127445902276296053135705198905685614;

    
    uint256 constant IC0x = 21066364491548355970638149484402444798784049286910841019884277828100389217382;
    uint256 constant IC0y = 16176627112845378045668386029444947637929073335716222349333469407375285016877;
    
    uint256 constant IC1x = 19379055164796783119697621772837729661645782535229301020842616706976977941183;
    uint256 constant IC1y = 8731760749927245587645165378538084035659161895255481100457852312783932447315;
    
    uint256 constant IC2x = 10031216735910076220350209346509402039145418557937315287435146519926004880060;
    uint256 constant IC2y = 10299443085639654214122589920907318279214819299465856220020130908850741271108;
    
    uint256 constant IC3x = 7767900609792342274812392246253783439171183778089300541555695809600657687452;
    uint256 constant IC3y = 10826815710403381417779710162607710057084916913959561468037722535623385998597;
    
    uint256 constant IC4x = 15848754801839674043725920203253015301898725244453936659193493633236891684341;
    uint256 constant IC4y = 10431948945271455054668585993935435213617724014776171157656368841190406085825;
    
    uint256 constant IC5x = 9089990498735101343544554930645871318470626628696409436848289148193891572709;
    uint256 constant IC5y = 19529486190461660108572146319235157793572852663589106478947810949854939534194;
    
    uint256 constant IC6x = 21063028259641872935102216805606549246425176060583985392824466114304562559690;
    uint256 constant IC6y = 4426643472043081591176153112742940384803651734878156067426856962472604235338;
    
    uint256 constant IC7x = 17339808492002170365965552775343698360675238021313046984748468361443539469492;
    uint256 constant IC7y = 4331651524838934166994076669337851103185823936629004410496308895655893955968;
    
    uint256 constant IC8x = 4947387572052842611852773993796045138371733750810353474447294856790550392902;
    uint256 constant IC8y = 7635343971291567615265594084858427364140447818839933794024201154714197008725;
    
    uint256 constant IC9x = 16112986840075755944534999039498105440529897476960951769412797859789444421637;
    uint256 constant IC9y = 1145289859802855463715420894473689148730538134026870384889770399616917437196;
    
    uint256 constant IC10x = 15788537250665573842189529876052371636455956016090962543033321154342254418513;
    uint256 constant IC10y = 21565930810373915413920126532826023255016476393210339862662379761570473829974;
    
    uint256 constant IC11x = 5603733587130704092437340615654134128349816553719184119784168981830129235296;
    uint256 constant IC11y = 18460903036023183586462238127580392243031159529988571907881737506029869132033;
    
    uint256 constant IC12x = 20923678493768862489380578759975413511403177200820617073103685211011030384262;
    uint256 constant IC12y = 11819451127497072548391050552523532768728674919318576053812349999065897809122;
    
    uint256 constant IC13x = 5765122221028713244319394728765844827719624416983569559737975412549131093365;
    uint256 constant IC13y = 16317882349566553117283084936816044665458321681537216507900930370621194482370;
    
    uint256 constant IC14x = 13863306495215669875181765599402906310414129847590193941570772738251293784850;
    uint256 constant IC14y = 442508494991488499472786986273523357264369962830029348915639613468048399261;
    
    uint256 constant IC15x = 5336078549910906246851184061458768289183838880728616227429344363455902140717;
    uint256 constant IC15y = 9631433181393953944990780933433765784603891735535806215510106159170633335459;
    
    uint256 constant IC16x = 10756476306678556711433004582172847450578412250083154714835183322637770983722;
    uint256 constant IC16y = 2325402908511899672568506170705861436434773046342629755348309946457991216160;
    
    uint256 constant IC17x = 13075491633688570836165700862452048626207421416269735043435812319940873761202;
    uint256 constant IC17y = 16963889255795292009062440176229535260200034043345013066502168684897201823394;
    
    uint256 constant IC18x = 19308527222322212502272464587285792537615866682216611208481070200712239270280;
    uint256 constant IC18y = 166526534656023502350038799866114594562792808006890970533269158136958423309;
    
    uint256 constant IC19x = 9232972310844091554668141498304800077040142993863222102390400883739310131442;
    uint256 constant IC19y = 10514148422147240362994536416339644057093852377699147744174842327410685739756;
    
    uint256 constant IC20x = 19576787420505609429835582379789758416516898622896810417195123647680001219732;
    uint256 constant IC20y = 11007030854440398092874920857103706158198212967677895945029601413523471714166;
    
    uint256 constant IC21x = 6879693446840480828459512173900967990636743084237448472571364198467102366951;
    uint256 constant IC21y = 13979412564985897901837719242511406583130476276897930367245524438240523670477;
    
    uint256 constant IC22x = 6513097600228808076589987998725465443275796176583562141110743025760601973609;
    uint256 constant IC22y = 17656031530734107454981048406587662042138207490937952231986791601796156028579;
    
    uint256 constant IC23x = 21313185828094662415545899304830463156482175060596983890214679206198119471206;
    uint256 constant IC23y = 11388564858610135914666093690987163581538008951228858696567137152195146333050;
    
    uint256 constant IC24x = 1721796594982150538701917854498964625798652302583834344029016225388487207631;
    uint256 constant IC24y = 5394316093869834338385947626773506869559822460291158776120179649725483553947;
    
    uint256 constant IC25x = 17248052142700607485325464706777943829615748162182813286981220926272988249073;
    uint256 constant IC25y = 9171966104461369883636286373056231185688694296084859238052726156393776107918;
    
    uint256 constant IC26x = 7927166036242462427414191078723928978173526958105154218709443685302792494314;
    uint256 constant IC26y = 7381699384598460524746835130652644096488851244215860699568526023890484720727;
    
    uint256 constant IC27x = 14093901533907456590938185273885293150296797908274138397659335969801938808728;
    uint256 constant IC27y = 2449169910855298904861896702298955811657835482200422067080940471250355940564;
    
    uint256 constant IC28x = 6764414123646644329672536906743007033005094068018196917274555740522994729216;
    uint256 constant IC28y = 17690507348573497627575989842757180157278319611711583562152551753766585369143;
    
    uint256 constant IC29x = 18680367131175262398097790118224611229595576641250067120852712811720149385566;
    uint256 constant IC29y = 21763856743864465392321069358003604214029367109836999656744557755083428625356;
    
    uint256 constant IC30x = 16862341098693313351818181903280755572682302425517917212353748185816389922311;
    uint256 constant IC30y = 3067736658753628935385731101067524731648336909494218227443250245091821756286;
    
    uint256 constant IC31x = 14878610971622696973402654129908583440986767590950419284880560638158757130545;
    uint256 constant IC31y = 12083209208737553086805941462325091120288323749190780014261203829841611961836;
    
    uint256 constant IC32x = 4942419245239182175376097035698246783709655906030937134521073318637744891198;
    uint256 constant IC32y = 9607115336706004831159742919238580221172968154273393345068045835024956371197;
    
    uint256 constant IC33x = 8837399069274261031516074484822396981828508997709819864350368723244351148744;
    uint256 constant IC33y = 2907818064357277167944665069554311761629608899640083491295241744274480305105;
    
    uint256 constant IC34x = 19307144317521843309340195494548361960721112025581600330975857957798054441847;
    uint256 constant IC34y = 993854831223506398624760210679548860848046275949002204282560503453050773909;
    
    uint256 constant IC35x = 11982111917611910191757401739793627544288311570891779625533358714548165500852;
    uint256 constant IC35y = 20450178274499787434234312986539836051017706103329516850251425846374863363720;
    
    uint256 constant IC36x = 13263245373905156736450682801536646225434805678113500338241102742894323350771;
    uint256 constant IC36y = 15569171339385340777682641026948486380146893983307340590403266327267965476316;
    
    uint256 constant IC37x = 2044064696745340873935014150178529242488515376040503034646134737315199543261;
    uint256 constant IC37y = 20954995120200110897211944320395730477401832718296634696530712582061802017193;
    
    uint256 constant IC38x = 18449324363476697663871415569364462859519778331310644458629927250733113131960;
    uint256 constant IC38y = 13193227132400140579051753767819536259075995796574760769429010260027605964920;
    
    uint256 constant IC39x = 17859990672349670107470447788943061107780746497504368048919490021936549464069;
    uint256 constant IC39y = 16621939031999742932620014932866790752731395728245751561524613694995002278197;
    
    uint256 constant IC40x = 16499611061931209993789844685336662433288055290410403315792416874706045523065;
    uint256 constant IC40y = 9848199681081481376180001229576182860890423621270969644838155038159872482421;
    
    uint256 constant IC41x = 7559368687626473800860513872940293227322515275202969578739952315387511041542;
    uint256 constant IC41y = 5116958670683385363834164910617338663436150628055060992417919487444590670350;
    
    uint256 constant IC42x = 17460734026855900575045841671520865822694634311095883083684178163923382494703;
    uint256 constant IC42y = 17043155883144969929429306467977759801111519631723470954520612908279371699895;
    
    uint256 constant IC43x = 6527370852487894650838095539904065952330305648896911718675632367923850964234;
    uint256 constant IC43y = 1877205653855287208303858717709041132204773918913348222855849054460928759975;
    
    uint256 constant IC44x = 682470403319207151146755948449661341646651985046479163650901012081228349077;
    uint256 constant IC44y = 10340341044446261211390844941730818812967379907545469686730591930227118273486;
    
    uint256 constant IC45x = 1271242597286047452207174531863463590209005312257738345293170718044718421617;
    uint256 constant IC45y = 4631913671676990667443266034435766912112312903786145621581874707355527592935;
    
    uint256 constant IC46x = 3497961232817071366800344942747813841438635427576588616985537175314796988286;
    uint256 constant IC46y = 7595035429957122424717178513715135891308128645147048492278950486106322543894;
    
    uint256 constant IC47x = 1531961639125702648472155105915134045349948800961969860423169415371540291495;
    uint256 constant IC47y = 15495795674155344072292516642008764318660549424766296071357357858968923355067;
    
    uint256 constant IC48x = 20009556922686390252822588473871113972996641533806613683412804822483979318892;
    uint256 constant IC48y = 18506482354590978941503149779918458898125485774331687321142803778362415411256;
    
    uint256 constant IC49x = 18359147620087572847463840108737188491692153892683887936272703774344569474789;
    uint256 constant IC49y = 3797491132331477124866320337953958126043200205212654763009866998027942950351;
    
    uint256 constant IC50x = 752085703078349380464947432731217024990270680833796638530233274028493806006;
    uint256 constant IC50y = 13807733009406769955177458134021130935423894470840262674122607957959819001692;
    
    uint256 constant IC51x = 9844662571859307283353942548146316627830366012856803353567407386557951315369;
    uint256 constant IC51y = 7730620622096995830184775368723967336197853048426061941676996516789760577469;
    
    uint256 constant IC52x = 17919921530152355146707514043141145041920671230870724051006095342509056757084;
    uint256 constant IC52y = 2868792227534356965860335942610058285851637676202647060838149630395754933092;
    
    uint256 constant IC53x = 829006287368193977841769298549885468742177759325092141106126776125428819189;
    uint256 constant IC53y = 19078232028888745071981974497971638207360040937155028022846599395131451065029;
    
    uint256 constant IC54x = 7100727579846614431304768531683818155151760374438673876695582664957484021074;
    uint256 constant IC54y = 13373835652072179535486287073574632966449451986062705474738227425380165787351;
    
    uint256 constant IC55x = 1748830648680870679734942659847247113864773923547464934035624204797907450485;
    uint256 constant IC55y = 6311331373311975427293164509203021226749309384997152141820364288241102173725;
    
    uint256 constant IC56x = 8830821064554339962695117878951829105945847691001138561874743041499193318089;
    uint256 constant IC56y = 3384991253339894071737793758921048943333259758477339477295787839598317057865;
    
    
    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[56] calldata _pubSignals) public view returns (bool) {
        assembly {
            function checkField(v) {
                if iszero(lt(v, r)) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }
            
            // G1 function to multiply a G1 value(x,y) to value in an address
            function g1_mulAccC(pR, x, y, s) {
                let success
                let mIn := mload(0x40)
                mstore(mIn, x)
                mstore(add(mIn, 32), y)
                mstore(add(mIn, 64), s)

                success := staticcall(sub(gas(), 2000), 7, mIn, 96, mIn, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }

                mstore(add(mIn, 64), mload(pR))
                mstore(add(mIn, 96), mload(add(pR, 32)))

                success := staticcall(sub(gas(), 2000), 6, mIn, 128, pR, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }

            function checkPairing(pA, pB, pC, pubSignals, pMem) -> isOk {
                let _pPairing := add(pMem, pPairing)
                let _pVk := add(pMem, pVk)

                mstore(_pVk, IC0x)
                mstore(add(_pVk, 32), IC0y)

                // Compute the linear combination vk_x
                
                
                g1_mulAccC(_pVk, IC1x, IC1y, calldataload(add(pubSignals, 0)))
                g1_mulAccC(_pVk, IC2x, IC2y, calldataload(add(pubSignals, 32)))
                g1_mulAccC(_pVk, IC3x, IC3y, calldataload(add(pubSignals, 64)))
                g1_mulAccC(_pVk, IC4x, IC4y, calldataload(add(pubSignals, 96)))
                g1_mulAccC(_pVk, IC5x, IC5y, calldataload(add(pubSignals, 128)))
                g1_mulAccC(_pVk, IC6x, IC6y, calldataload(add(pubSignals, 160)))
                g1_mulAccC(_pVk, IC7x, IC7y, calldataload(add(pubSignals, 192)))
                g1_mulAccC(_pVk, IC8x, IC8y, calldataload(add(pubSignals, 224)))
                g1_mulAccC(_pVk, IC9x, IC9y, calldataload(add(pubSignals, 256)))
                g1_mulAccC(_pVk, IC10x, IC10y, calldataload(add(pubSignals, 288)))
                g1_mulAccC(_pVk, IC11x, IC11y, calldataload(add(pubSignals, 320)))
                g1_mulAccC(_pVk, IC12x, IC12y, calldataload(add(pubSignals, 352)))
                g1_mulAccC(_pVk, IC13x, IC13y, calldataload(add(pubSignals, 384)))
                g1_mulAccC(_pVk, IC14x, IC14y, calldataload(add(pubSignals, 416)))
                g1_mulAccC(_pVk, IC15x, IC15y, calldataload(add(pubSignals, 448)))
                g1_mulAccC(_pVk, IC16x, IC16y, calldataload(add(pubSignals, 480)))
                g1_mulAccC(_pVk, IC17x, IC17y, calldataload(add(pubSignals, 512)))
                g1_mulAccC(_pVk, IC18x, IC18y, calldataload(add(pubSignals, 544)))
                g1_mulAccC(_pVk, IC19x, IC19y, calldataload(add(pubSignals, 576)))
                g1_mulAccC(_pVk, IC20x, IC20y, calldataload(add(pubSignals, 608)))
                g1_mulAccC(_pVk, IC21x, IC21y, calldataload(add(pubSignals, 640)))
                g1_mulAccC(_pVk, IC22x, IC22y, calldataload(add(pubSignals, 672)))
                g1_mulAccC(_pVk, IC23x, IC23y, calldataload(add(pubSignals, 704)))
                g1_mulAccC(_pVk, IC24x, IC24y, calldataload(add(pubSignals, 736)))
                g1_mulAccC(_pVk, IC25x, IC25y, calldataload(add(pubSignals, 768)))
                g1_mulAccC(_pVk, IC26x, IC26y, calldataload(add(pubSignals, 800)))
                g1_mulAccC(_pVk, IC27x, IC27y, calldataload(add(pubSignals, 832)))
                g1_mulAccC(_pVk, IC28x, IC28y, calldataload(add(pubSignals, 864)))
                g1_mulAccC(_pVk, IC29x, IC29y, calldataload(add(pubSignals, 896)))
                g1_mulAccC(_pVk, IC30x, IC30y, calldataload(add(pubSignals, 928)))
                g1_mulAccC(_pVk, IC31x, IC31y, calldataload(add(pubSignals, 960)))
                g1_mulAccC(_pVk, IC32x, IC32y, calldataload(add(pubSignals, 992)))
                g1_mulAccC(_pVk, IC33x, IC33y, calldataload(add(pubSignals, 1024)))
                g1_mulAccC(_pVk, IC34x, IC34y, calldataload(add(pubSignals, 1056)))
                g1_mulAccC(_pVk, IC35x, IC35y, calldataload(add(pubSignals, 1088)))
                g1_mulAccC(_pVk, IC36x, IC36y, calldataload(add(pubSignals, 1120)))
                g1_mulAccC(_pVk, IC37x, IC37y, calldataload(add(pubSignals, 1152)))
                g1_mulAccC(_pVk, IC38x, IC38y, calldataload(add(pubSignals, 1184)))
                g1_mulAccC(_pVk, IC39x, IC39y, calldataload(add(pubSignals, 1216)))
                g1_mulAccC(_pVk, IC40x, IC40y, calldataload(add(pubSignals, 1248)))
                g1_mulAccC(_pVk, IC41x, IC41y, calldataload(add(pubSignals, 1280)))
                g1_mulAccC(_pVk, IC42x, IC42y, calldataload(add(pubSignals, 1312)))
                g1_mulAccC(_pVk, IC43x, IC43y, calldataload(add(pubSignals, 1344)))
                g1_mulAccC(_pVk, IC44x, IC44y, calldataload(add(pubSignals, 1376)))
                g1_mulAccC(_pVk, IC45x, IC45y, calldataload(add(pubSignals, 1408)))
                g1_mulAccC(_pVk, IC46x, IC46y, calldataload(add(pubSignals, 1440)))
                g1_mulAccC(_pVk, IC47x, IC47y, calldataload(add(pubSignals, 1472)))
                g1_mulAccC(_pVk, IC48x, IC48y, calldataload(add(pubSignals, 1504)))
                g1_mulAccC(_pVk, IC49x, IC49y, calldataload(add(pubSignals, 1536)))
                g1_mulAccC(_pVk, IC50x, IC50y, calldataload(add(pubSignals, 1568)))
                g1_mulAccC(_pVk, IC51x, IC51y, calldataload(add(pubSignals, 1600)))
                g1_mulAccC(_pVk, IC52x, IC52y, calldataload(add(pubSignals, 1632)))
                g1_mulAccC(_pVk, IC53x, IC53y, calldataload(add(pubSignals, 1664)))
                g1_mulAccC(_pVk, IC54x, IC54y, calldataload(add(pubSignals, 1696)))
                g1_mulAccC(_pVk, IC55x, IC55y, calldataload(add(pubSignals, 1728)))
                g1_mulAccC(_pVk, IC56x, IC56y, calldataload(add(pubSignals, 1760)))

                // -A
                mstore(_pPairing, calldataload(pA))
                mstore(add(_pPairing, 32), mod(sub(q, calldataload(add(pA, 32))), q))

                // B
                mstore(add(_pPairing, 64), calldataload(pB))
                mstore(add(_pPairing, 96), calldataload(add(pB, 32)))
                mstore(add(_pPairing, 128), calldataload(add(pB, 64)))
                mstore(add(_pPairing, 160), calldataload(add(pB, 96)))

                // alpha1
                mstore(add(_pPairing, 192), alphax)
                mstore(add(_pPairing, 224), alphay)

                // beta2
                mstore(add(_pPairing, 256), betax1)
                mstore(add(_pPairing, 288), betax2)
                mstore(add(_pPairing, 320), betay1)
                mstore(add(_pPairing, 352), betay2)

                // vk_x
                mstore(add(_pPairing, 384), mload(add(pMem, pVk)))
                mstore(add(_pPairing, 416), mload(add(pMem, add(pVk, 32))))


                // gamma2
                mstore(add(_pPairing, 448), gammax1)
                mstore(add(_pPairing, 480), gammax2)
                mstore(add(_pPairing, 512), gammay1)
                mstore(add(_pPairing, 544), gammay2)

                // C
                mstore(add(_pPairing, 576), calldataload(pC))
                mstore(add(_pPairing, 608), calldataload(add(pC, 32)))

                // delta2
                mstore(add(_pPairing, 640), deltax1)
                mstore(add(_pPairing, 672), deltax2)
                mstore(add(_pPairing, 704), deltay1)
                mstore(add(_pPairing, 736), deltay2)


                let success := staticcall(sub(gas(), 2000), 8, _pPairing, 768, _pPairing, 0x20)

                isOk := and(success, mload(_pPairing))
            }

            let pMem := mload(0x40)
            mstore(0x40, add(pMem, pLastMem))

            // Validate that all evaluations ∈ F
            
            checkField(calldataload(add(_pubSignals, 0)))
            
            checkField(calldataload(add(_pubSignals, 32)))
            
            checkField(calldataload(add(_pubSignals, 64)))
            
            checkField(calldataload(add(_pubSignals, 96)))
            
            checkField(calldataload(add(_pubSignals, 128)))
            
            checkField(calldataload(add(_pubSignals, 160)))
            
            checkField(calldataload(add(_pubSignals, 192)))
            
            checkField(calldataload(add(_pubSignals, 224)))
            
            checkField(calldataload(add(_pubSignals, 256)))
            
            checkField(calldataload(add(_pubSignals, 288)))
            
            checkField(calldataload(add(_pubSignals, 320)))
            
            checkField(calldataload(add(_pubSignals, 352)))
            
            checkField(calldataload(add(_pubSignals, 384)))
            
            checkField(calldataload(add(_pubSignals, 416)))
            
            checkField(calldataload(add(_pubSignals, 448)))
            
            checkField(calldataload(add(_pubSignals, 480)))
            
            checkField(calldataload(add(_pubSignals, 512)))
            
            checkField(calldataload(add(_pubSignals, 544)))
            
            checkField(calldataload(add(_pubSignals, 576)))
            
            checkField(calldataload(add(_pubSignals, 608)))
            
            checkField(calldataload(add(_pubSignals, 640)))
            
            checkField(calldataload(add(_pubSignals, 672)))
            
            checkField(calldataload(add(_pubSignals, 704)))
            
            checkField(calldataload(add(_pubSignals, 736)))
            
            checkField(calldataload(add(_pubSignals, 768)))
            
            checkField(calldataload(add(_pubSignals, 800)))
            
            checkField(calldataload(add(_pubSignals, 832)))
            
            checkField(calldataload(add(_pubSignals, 864)))
            
            checkField(calldataload(add(_pubSignals, 896)))
            
            checkField(calldataload(add(_pubSignals, 928)))
            
            checkField(calldataload(add(_pubSignals, 960)))
            
            checkField(calldataload(add(_pubSignals, 992)))
            
            checkField(calldataload(add(_pubSignals, 1024)))
            
            checkField(calldataload(add(_pubSignals, 1056)))
            
            checkField(calldataload(add(_pubSignals, 1088)))
            
            checkField(calldataload(add(_pubSignals, 1120)))
            
            checkField(calldataload(add(_pubSignals, 1152)))
            
            checkField(calldataload(add(_pubSignals, 1184)))
            
            checkField(calldataload(add(_pubSignals, 1216)))
            
            checkField(calldataload(add(_pubSignals, 1248)))
            
            checkField(calldataload(add(_pubSignals, 1280)))
            
            checkField(calldataload(add(_pubSignals, 1312)))
            
            checkField(calldataload(add(_pubSignals, 1344)))
            
            checkField(calldataload(add(_pubSignals, 1376)))
            
            checkField(calldataload(add(_pubSignals, 1408)))
            
            checkField(calldataload(add(_pubSignals, 1440)))
            
            checkField(calldataload(add(_pubSignals, 1472)))
            
            checkField(calldataload(add(_pubSignals, 1504)))
            
            checkField(calldataload(add(_pubSignals, 1536)))
            
            checkField(calldataload(add(_pubSignals, 1568)))
            
            checkField(calldataload(add(_pubSignals, 1600)))
            
            checkField(calldataload(add(_pubSignals, 1632)))
            
            checkField(calldataload(add(_pubSignals, 1664)))
            
            checkField(calldataload(add(_pubSignals, 1696)))
            
            checkField(calldataload(add(_pubSignals, 1728)))
            
            checkField(calldataload(add(_pubSignals, 1760)))
            
            checkField(calldataload(add(_pubSignals, 1792)))
            

            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
            
            return(0, 0x20)
        }
    }
}


/* =============================== */
/* Nova+CycleFold Decider verifier */
/**
 * @notice  Computes the decomposition of a `uint256` into num_limbs limbs of bits_per_limb bits each.
 * @dev     Compatible with sonobe::folding-schemes::folding::circuits::nonnative::nonnative_field_to_field_elements.
 */
library LimbsDecomposition {
    function decompose(uint256 x) internal pure returns (uint256[5] memory) {
        uint256[5] memory limbs;
        for (uint8 i = 0; i < 5; i++) {
            limbs[i] = (x >> (55 * i)) & ((1 << 55) - 1);
        }
        return limbs;
    }
}

/**
 * @author PSE & 0xPARC
 * @title  Interface for the NovaDecider contract hiding proof details.
 * @dev    This interface enables calling the verifyNovaProof function without exposing the proof details.
 */
interface OpaqueDecider {
    /**
     * @notice  Verifies a Nova+CycleFold proof given initial and final IVC states, number of steps and the rest proof inputs concatenated.
     * @dev     This function should simply reorganize arguments and pass them to the proper verification function.
     */
    function verifyOpaqueNovaProofWithInputs(
        uint256 steps, // number of folded steps (i)
        uint256[10] calldata initial_state, // initial IVC state (z0)
        uint256[10] calldata final_state, // IVC state after i steps (zi)
        uint256[25] calldata proof // the rest of the decider inputs
    ) external view returns (bool);

    /**
     * @notice  Verifies a Nova+CycleFold proof given all the proof inputs collected in a single array.
     * @dev     This function should simply reorganize arguments and pass them to the proper verification function.
     */
    function verifyOpaqueNovaProof(uint256[46] calldata proof) external view returns (bool);
}

/**
 * @author  PSE & 0xPARC
 * @title   NovaDecider contract, for verifying Nova IVC SNARK proofs.
 * @dev     This is an askama template which, when templated, features a Groth16 and KZG10 verifiers from which this contract inherits.
 */
contract NovaDecider is Groth16Verifier, KZG10Verifier, OpaqueDecider {
    /**
     * @notice  Computes the linear combination of a and b with r as the coefficient.
     * @dev     All ops are done mod the BN254 scalar field prime
     */
    function rlc(uint256 a, uint256 r, uint256 b) internal pure returns (uint256 result) {
        assembly {
            result := addmod(a, mulmod(r, b, BN254_SCALAR_FIELD), BN254_SCALAR_FIELD)
        }
    }

    /**
     * @notice  Verifies a nova cyclefold proof consisting of two KZG proofs and of a groth16 proof.
     * @dev     The selector of this function is "dynamic", since it depends on `z_len`.
     */
    function verifyNovaProof(
        // inputs are grouped to prevent errors due stack too deep
        uint256[21] calldata i_z0_zi, // [i, z0, zi] where |z0| == |zi|
        uint256[4] calldata U_i_cmW_U_i_cmE, // [U_i_cmW[2], U_i_cmE[2]]
        uint256[2] calldata u_i_cmW, // [u_i_cmW[2]]
        uint256[3] calldata cmT_r, // [cmT[2], r]
        uint256[2] calldata pA, // groth16 
        uint256[2][2] calldata pB, // groth16
        uint256[2] calldata pC, // groth16
        uint256[4] calldata challenge_W_challenge_E_kzg_evals, // [challenge_W, challenge_E, eval_W, eval_E]
        uint256[2][2] calldata kzg_proof // [proof_W, proof_E]
    ) public view returns (bool) {

        require(i_z0_zi[0] >= 2, "Folding: the number of folded steps should be at least 2");

        // from gamma_abc_len, we subtract 1. 
        uint256[56] memory public_inputs; 

        public_inputs[0] = 7527084154749694577072022779014199436803884585989664205260012881668218884359;
        public_inputs[1] = i_z0_zi[0];

        for (uint i = 0; i < 20; i++) {
            public_inputs[2 + i] = i_z0_zi[1 + i];
        }

        {
            // U_i.cmW + r * u_i.cmW
            uint256[2] memory mulScalarPoint = super.mulScalar([u_i_cmW[0], u_i_cmW[1]], cmT_r[2]);
            uint256[2] memory cmW = super.add([U_i_cmW_U_i_cmE[0], U_i_cmW_U_i_cmE[1]], mulScalarPoint);

            {
                uint256[5] memory cmW_x_limbs = LimbsDecomposition.decompose(cmW[0]);
                uint256[5] memory cmW_y_limbs = LimbsDecomposition.decompose(cmW[1]);
        
                for (uint8 k = 0; k < 5; k++) {
                    public_inputs[22 + k] = cmW_x_limbs[k];
                    public_inputs[27 + k] = cmW_y_limbs[k];
                }
            }
        
            require(this.check(cmW, kzg_proof[0], challenge_W_challenge_E_kzg_evals[0], challenge_W_challenge_E_kzg_evals[2]), "KZG: verifying proof for challenge W failed");
        }

        {
            // U_i.cmE + r * cmT
            uint256[2] memory mulScalarPoint = super.mulScalar([cmT_r[0], cmT_r[1]], cmT_r[2]);
            uint256[2] memory cmE = super.add([U_i_cmW_U_i_cmE[2], U_i_cmW_U_i_cmE[3]], mulScalarPoint);

            {
                uint256[5] memory cmE_x_limbs = LimbsDecomposition.decompose(cmE[0]);
                uint256[5] memory cmE_y_limbs = LimbsDecomposition.decompose(cmE[1]);
            
                for (uint8 k = 0; k < 5; k++) {
                    public_inputs[32 + k] = cmE_x_limbs[k];
                    public_inputs[37 + k] = cmE_y_limbs[k];
                }
            }

            require(this.check(cmE, kzg_proof[1], challenge_W_challenge_E_kzg_evals[1], challenge_W_challenge_E_kzg_evals[3]), "KZG: verifying proof for challenge E failed");
        }

        {
            // add challenges
            public_inputs[42] = challenge_W_challenge_E_kzg_evals[0];
            public_inputs[43] = challenge_W_challenge_E_kzg_evals[1];
            public_inputs[44] = challenge_W_challenge_E_kzg_evals[2];
            public_inputs[45] = challenge_W_challenge_E_kzg_evals[3];

            uint256[5] memory cmT_x_limbs;
            uint256[5] memory cmT_y_limbs;
        
            cmT_x_limbs = LimbsDecomposition.decompose(cmT_r[0]);
            cmT_y_limbs = LimbsDecomposition.decompose(cmT_r[1]);
        
            for (uint8 k = 0; k < 5; k++) {
                public_inputs[42 + 4 + k] = cmT_x_limbs[k]; 
                public_inputs[47 + 4 + k] = cmT_y_limbs[k];
            }

            bool success_g16 = this.verifyProof(pA, pB, pC, public_inputs);
            require(success_g16 == true, "Groth16: verifying proof failed");
        }

        return(true);
    }

    /**
     * @notice  Verifies a Nova+CycleFold proof given initial and final IVC states, number of steps and the rest proof inputs concatenated.
     * @dev     Simply reorganization of arguments and call to the `verifyNovaProof` function.
     */
    function verifyOpaqueNovaProofWithInputs(
        uint256 steps,
        uint256[10] calldata initial_state,
        uint256[10] calldata final_state,
        uint256[25] calldata proof
    ) public override view returns (bool) {
        uint256[1 + 2 * 10] memory i_z0_zi;
        i_z0_zi[0] = steps;
        for (uint256 i = 0; i < 10; i++) {
            i_z0_zi[i + 1] = initial_state[i];
            i_z0_zi[i + 1 + 10] = final_state[i];
        }

        uint256[4] memory U_i_cmW_U_i_cmE = [proof[0], proof[1], proof[2], proof[3]];
        uint256[2] memory u_i_cmW = [proof[4], proof[5]];
        uint256[3] memory cmT_r = [proof[6], proof[7], proof[8]];
        uint256[2] memory pA = [proof[9], proof[10]];
        uint256[2][2] memory pB = [[proof[11], proof[12]], [proof[13], proof[14]]];
        uint256[2] memory pC = [proof[15], proof[16]];
        uint256[4] memory challenge_W_challenge_E_kzg_evals = [proof[17], proof[18], proof[19], proof[20]];
        uint256[2][2] memory kzg_proof = [[proof[21], proof[22]], [proof[23], proof[24]]];

        return this.verifyNovaProof(
            i_z0_zi,
            U_i_cmW_U_i_cmE,
            u_i_cmW,
            cmT_r,
            pA,
            pB,
            pC,
            challenge_W_challenge_E_kzg_evals,
            kzg_proof
        );
    }

    /**
     * @notice  Verifies a Nova+CycleFold proof given all proof inputs concatenated.
     * @dev     Simply reorganization of arguments and call to the `verifyNovaProof` function.
     */
    function verifyOpaqueNovaProof(uint256[46] calldata proof) public override view returns (bool) {
        uint256[10] memory z0;
        uint256[10] memory zi;
        for (uint256 i = 0; i < 10; i++) {
            z0[i] = proof[i + 1];
            zi[i] = proof[i + 1 + 10];
        }

        uint256[25] memory extracted_proof;
        for (uint256 i = 0; i < 25; i++) {
            extracted_proof[i] = proof[21 + i];
        }

        return this.verifyOpaqueNovaProofWithInputs(proof[0], z0, zi, extracted_proof);
    }
}