import React, { useState } from "react";

const SitterCryptoTest = () => {
    // 입력하는 시터 정보
    const [sitterInfo, setSitterInfo] = useState({
        realName: "홍길동",
        accountNumber: "123-456-789012",
        bankName: "국민은행",
    });

    // AES 키와 IV를 Base64 인코딩된 문자열로 저장
    // AES: 대칭키 암호화 방식으로, 암호화와 복호화에 같은 키를 사용
    const [aesKey, setAesKey] = useState("");
    const [aesIV, setAesIV] = useState(""); // IV: 초기화 벡터, 암호화 보안성 향상

    // RSA 공개키, 개인키 JWK JSON 문자열 형태로 저장
    // RSA: 비대칭키 암호화 방식, 공개키로 암호화하고 개인키로 복호화
    const [rsaPublicKeyJwk, setRsaPublicKeyJwk] = useState<string>("");
    const [rsaPrivateKeyJwk, setRsaPrivateKeyJwk] = useState<string>("");

    // AES 암호화된 시터 정보 (Base64 인코딩된 문자열)
    const [encryptedData, setEncryptedData] = useState({
        realName: "",
        accountNumber: "",
        bankName: "",
    });

    // AES 복호화된 시터 정보 (복호화 후 평문)
    const [decryptedData, setDecryptedData] = useState({
        realName: "",
        accountNumber: "",
        bankName: "",
    });

    // UI 상태 관리
    const [showKeys, setShowKeys] = useState(false);
    const [copied, setCopied] = useState<string | null>(null);
    const [isLoading, setIsLoading] = useState(false);

    // 클립보드 복사 기능
    const copyToClipboard = async (text: string, type: string) => {
        try {
            await navigator.clipboard.writeText(text);
            setCopied(type);
            setTimeout(() => setCopied(null), 2000);
        } catch (err) {
            console.error('복사 실패:', err);
        }
    };

    // AES 키와 IV를 생성하는 함수
    // Web Crypto API 사용: 브라우저 내장 암호화 API로 보안성이 높음
    const generateAESKeys = async () => {
        setIsLoading(true);
        try {
            // AES-CBC 방식, 256비트 키 생성 (강력한 대칭키 암호화)
            const key = await crypto.subtle.generateKey(
                { name: "AES-CBC", length: 256 }, // CBC: Cipher Block Chaining 모드
                true, // 추출 가능 (exportKey 가능)
                ["encrypt", "decrypt"]
            );

            // 생성된 키를 raw (바이트 배열) 형태로 추출
            const rawKey = await crypto.subtle.exportKey("raw", key);
            // 16바이트 IV 생성 (AES-CBC에서 IV 크기는 16바이트 고정)
            const iv = crypto.getRandomValues(new Uint8Array(16));

            // Base64 인코딩하여 문자열로 변환 후 상태에 저장
            setAesKey(btoa(String.fromCharCode(...new Uint8Array(rawKey))));
            setAesIV(btoa(String.fromCharCode(...iv)));
        } catch (e) {
            console.error("AES 키 생성 실패", e);
            alert("AES 키 생성에 실패했습니다.");
        } finally {
            setIsLoading(false);
        }
    };

    // RSA 키쌍 생성 및 JWK 포맷으로 변환 후 상태 저장
    // RSA-OAEP: 최적 비대칭 암호화 패딩, RSA의 보안 강화 버전
    const generateRSAKeyPair = async () => {
        setIsLoading(true);
        try {
            // RSA-OAEP 방식, 2048비트 키, SHA-256 해시 사용
            const keyPair = await crypto.subtle.generateKey(
                {
                    name: "RSA-OAEP",
                    modulusLength: 2048, // 키 길이: 2048비트 (안전한 수준)
                    publicExponent: new Uint8Array([1, 0, 1]), // 65537 (표준 공개 지수)
                    hash: "SHA-256", // 해시 함수: SHA-256 사용
                },
                true, // 키 추출 가능
                ["encrypt", "decrypt"]
            );

            // 공개키와 개인키를 JWK(JSON Web Key) 형식으로 추출
            // JWK: JSON 형태로 키를 표현하는 표준 형식
            const publicKeyJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
            const privateKeyJwk = await crypto.subtle.exportKey("jwk", keyPair.privateKey);

            // JSON 문자열로 예쁘게 포맷 후 상태에 저장
            setRsaPublicKeyJwk(JSON.stringify(publicKeyJwk, null, 2));
            setRsaPrivateKeyJwk(JSON.stringify(privateKeyJwk, null, 2));
        } catch (e) {
            console.error("RSA 키쌍 생성 실패", e);
            alert("RSA 키쌍 생성에 실패했습니다.");
        } finally {
            setIsLoading(false);
        }
    };

    // AES 암호화 함수 - 대칭키 방식으로 빠르고 효율적
    async function encryptAES(plainText: string, base64Key: string, base64Iv: string) {
        // Base64 디코딩: 문자열 → 바이트 배열 변환
        const keyBytes = Uint8Array.from(atob(base64Key), (c) => c.charCodeAt(0));
        const ivBytes = Uint8Array.from(atob(base64Iv), (c) => c.charCodeAt(0));

        // AES 키를 CryptoKey 객체로 import (Web Crypto API에서 사용 가능한 형태)
        const cryptoKey = await crypto.subtle.importKey("raw", keyBytes, "AES-CBC", false, ["encrypt"]);

        // 평문 문자열을 UTF-8 바이트 배열로 변환
        const encoder = new TextEncoder();
        const data = encoder.encode(plainText);

        // AES-CBC 방식으로 암호화 수행
        const encrypted = await crypto.subtle.encrypt({ name: "AES-CBC", iv: ivBytes }, cryptoKey, data);

        // 암호화된 ArrayBuffer → Base64 문자열로 변환하여 반환
        return btoa(String.fromCharCode(...new Uint8Array(encrypted)));
    }

    // AES 복호화 함수 - 암호문을 원본 평문으로 복원
    async function decryptAES(encryptedBase64: string, base64Key: string, base64Iv: string) {
        // Base64 → Uint8Array 변환
        const keyBytes = Uint8Array.from(atob(base64Key), (c) => c.charCodeAt(0));
        const ivBytes = Uint8Array.from(atob(base64Iv), (c) => c.charCodeAt(0));
        const encryptedBytes = Uint8Array.from(atob(encryptedBase64), (c) => c.charCodeAt(0));

        // AES 키를 CryptoKey 객체로 import
        const cryptoKey = await crypto.subtle.importKey("raw", keyBytes, "AES-CBC", false, ["decrypt"]);

        // AES-CBC 방식으로 복호화 수행
        const decrypted = await crypto.subtle.decrypt({ name: "AES-CBC", iv: ivBytes }, cryptoKey, encryptedBytes);

        // 복호화된 ArrayBuffer를 UTF-8 문자열로 변환 후 반환
        const decoder = new TextDecoder();
        return decoder.decode(decrypted);
    }

    // 시터 정보 각각 AES 암호화 후 상태에 저장
    const encryptSitterInfo = async () => {
        if (!aesKey || !aesIV) {
            alert("먼저 AES 키를 생성해주세요.");
            return;
        }
        setIsLoading(true);
        try {
            // 각각 평문 필드 암호화
            const realNameEnc = await encryptAES(sitterInfo.realName, aesKey, aesIV);
            const accNumEnc = await encryptAES(sitterInfo.accountNumber, aesKey, aesIV);
            const bankNameEnc = await encryptAES(sitterInfo.bankName, aesKey, aesIV);

            // 암호화된 결과를 상태에 저장
            setEncryptedData({ realName: realNameEnc, accountNumber: accNumEnc, bankName: bankNameEnc });
        } catch (e: any) {
            alert("암호화 실패: " + e.message);
        } finally {
            setIsLoading(false);
        }
    };

    // 암호화된 시터 정보를 AES 복호화 후 상태에 저장
    const decryptSitterInfo = async () => {
        if (!encryptedData.realName) {
            alert("먼저 암호화된 데이터를 생성해주세요.");
            return;
        }
        setIsLoading(true);
        try {
            // 각각 암호문 복호화
            const realNameDec = await decryptAES(encryptedData.realName, aesKey, aesIV);
            const accNumDec = await decryptAES(encryptedData.accountNumber, aesKey, aesIV);
            const bankNameDec = await decryptAES(encryptedData.bankName, aesKey, aesIV);

            // 복호화된 결과를 상태에 저장
            setDecryptedData({ realName: realNameDec, accountNumber: accNumDec, bankName: bankNameDec });
        } catch (e: any) {
            alert("복호화 실패: " + e.message);
        } finally {
            setIsLoading(false);
        }
    };

    return (
        <div className="min-h-screen bg-gray-50 py-8 px-4">
            <div className="max-w-5xl mx-auto">
                <div className="text-center mb-12">
                    <div className="flex justify-center items-center gap-3 mb-4">
                        <h1 className="text-3xl font-light text-gray-900">
                            🔒 Crypto Test
                        </h1>
                    </div>
                    <p className="text-gray-600">
                        AES & RSA 암호화 테스트 환경
                    </p>
                </div>

                <div className="bg-white rounded-xl shadow-sm border border-gray-200 p-8 mb-8">
                    <h2 className="text-lg font-medium text-gray-900 mb-6">시터 정보</h2>
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                        <div>
                            <label className="block text-sm font-medium text-gray-700 mb-2">실명</label>
                            <input
                                type="text"
                                value={sitterInfo.realName}
                                onChange={(e) => setSitterInfo({ ...sitterInfo, realName: e.target.value })}
                                className="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent outline-none transition-all"
                            />
                        </div>
                        <div>
                            <label className="block text-sm font-medium text-gray-700 mb-2">계좌번호</label>
                            <input
                                type="text"
                                value={sitterInfo.accountNumber}
                                onChange={(e) => setSitterInfo({ ...sitterInfo, accountNumber: e.target.value })}
                                className="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent outline-none transition-all"
                            />
                        </div>
                        <div>
                            <label className="block text-sm font-medium text-gray-700 mb-2">은행명</label>
                            <input
                                type="text"
                                value={sitterInfo.bankName}
                                onChange={(e) => setSitterInfo({ ...sitterInfo, bankName: e.target.value })}
                                className="w-full px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent outline-none transition-all"
                            />
                        </div>
                    </div>
                </div>

                {/* 키 생성 및 암호화 버튼 */}
                <div className="flex flex-wrap gap-3 justify-center mb-8">
                    <button
                        onClick={generateRSAKeyPair}
                        disabled={isLoading}
                        className="px-6 py-2 bg-gray-900 text-white rounded-lg hover:bg-gray-800 disabled:opacity-50 disabled:cursor-not-allowed transition-colors flex items-center gap-2"
                    >
                       🔒  RSA 키 생성
                    </button>
                    <button
                        onClick={generateAESKeys}
                        disabled={isLoading}
                        className="px-6 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors flex items-center gap-2"
                    >
                        🔑 AES 키 생성
                    </button>
                    <button
                        onClick={encryptSitterInfo}
                        disabled={isLoading || !aesKey}
                        className="px-6 py-2 bg-red-600 text-white rounded-lg hover:bg-red-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors flex items-center gap-2"
                    >
                        🔒  암호화
                    </button>
                    <button
                        onClick={decryptSitterInfo}
                        disabled={isLoading || !encryptedData.realName}
                        className="px-6 py-2 bg-green-600 text-white rounded-lg hover:bg-green-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors flex items-center gap-2"
                    >
                        🔒 복호화
                    </button>
                </div>

                {/* AES 키 정보 */}
                {(aesKey || aesIV) && (
                    <div className="bg-white rounded-xl shadow-sm border border-gray-200 p-6 mb-8">
                        <div className="flex items-center justify-between mb-4">
                            <h3 className="text-lg font-medium text-gray-900">AES 키 정보</h3>
                            <button
                                onClick={() => setShowKeys(!showKeys)}
                                className="text-gray-500 hover:text-gray-700 transition-colors"
                            >
                                {showKeys ? '🙈' : '👁️'}
                            </button>
                        </div>
                        {showKeys && (
                            <div className="space-y-4">
                                <div>
                                    <div className="flex items-center justify-between mb-2">
                                        <label className="text-sm font-medium text-gray-700">Key (256-bit)</label>
                                        <button
                                            onClick={() => copyToClipboard(aesKey, 'key')}
                                            className="text-gray-400 hover:text-gray-600 transition-colors"
                                        >
                                            {copied === 'key' ? '✅' : '📋'}
                                        </button>
                                    </div>
                                    <div className="p-3 bg-gray-50 rounded-lg font-mono text-sm text-gray-700 break-all">
                                        {aesKey}
                                    </div>
                                </div>
                                <div>
                                    <div className="flex items-center justify-between mb-2">
                                        <label className="text-sm font-medium text-gray-700">IV (128-bit)</label>
                                        <button
                                            onClick={() => copyToClipboard(aesIV, 'iv')}
                                            className="text-gray-400 hover:text-gray-600 transition-colors"
                                        >
                                            {copied === 'iv' ? '✅' : '📋'}
                                        </button>
                                    </div>
                                    <div className="p-3 bg-gray-50 rounded-lg font-mono text-sm text-gray-700 break-all">
                                        {aesIV}
                                    </div>
                                </div>
                            </div>
                        )}
                    </div>
                )}

                {/* 암호화/복호화 결과 */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 mb-8">
                    {/* 암호화된 데이터 */}
                    <div className="bg-white rounded-xl shadow-sm border border-gray-200 p-6">
                        <h3 className="text-lg font-medium text-gray-900 mb-4 flex items-center gap-2">
                            🔒 암호화된 데이터
                        </h3>
                        <div className="space-y-4">
                            <div>
                                <label className="text-sm font-medium text-gray-700">실명</label>
                                <div className="mt-1 p-3 bg-gray-50 rounded-lg font-mono text-sm text-gray-600 break-all min-h-[3rem] flex items-center">
                                    {encryptedData.realName || "암호화된 데이터가 없습니다."}
                                </div>
                            </div>
                            <div>
                                <label className="text-sm font-medium text-gray-700">계좌번호</label>
                                <div className="mt-1 p-3 bg-gray-50 rounded-lg font-mono text-sm text-gray-600 break-all min-h-[3rem] flex items-center">
                                    {encryptedData.accountNumber || "암호화된 데이터가 없습니다."}
                                </div>
                            </div>
                            <div>
                                <label className="text-sm font-medium text-gray-700">은행명</label>
                                <div className="mt-1 p-3 bg-gray-50 rounded-lg font-mono text-sm text-gray-600 break-all min-h-[3rem] flex items-center">
                                    {encryptedData.bankName || "암호화된 데이터가 없습니다."}
                                </div>
                            </div>
                        </div>
                    </div>

                    {/* 복호화된 데이터 */}
                    <div className="bg-white rounded-xl shadow-sm border border-gray-200 p-6">
                        <h3 className="text-lg font-medium text-gray-900 mb-4 flex items-center gap-2">
                           🔓 복호화된 데이터
                        </h3>
                        <div className="space-y-4">
                            <div>
                                <label className="text-sm font-medium text-gray-700">실명</label>
                                <div className="mt-1 p-3 bg-gray-50 rounded-lg text-sm text-gray-900 min-h-[3rem] flex items-center">
                                    {decryptedData.realName || "복호화된 데이터가 없습니다."}
                                </div>
                            </div>
                            <div>
                                <label className="text-sm font-medium text-gray-700">계좌번호</label>
                                <div className="mt-1 p-3 bg-gray-50 rounded-lg text-sm text-gray-900 min-h-[3rem] flex items-center">
                                    {decryptedData.accountNumber || "복호화된 데이터가 없습니다."}
                                </div>
                            </div>
                            <div>
                                <label className="text-sm font-medium text-gray-700">은행명</label>
                                <div className="mt-1 p-3 bg-gray-50 rounded-lg text-sm text-gray-900 min-h-[3rem] flex items-center">
                                    {decryptedData.bankName || "복호화된 데이터가 없습니다."}
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                {/* RSA 키 표시 */}
                {(rsaPublicKeyJwk || rsaPrivateKeyJwk) && (
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
                        {/* 공개키 */}
                        {rsaPublicKeyJwk && (
                            <div className="bg-white rounded-xl shadow-sm border border-gray-200 p-6">
                                <div className="flex items-center justify-between mb-4">
                                    <h3 className="text-lg font-medium text-gray-900">RSA 공개키</h3>
                                    <button
                                        onClick={() => copyToClipboard(rsaPublicKeyJwk, 'publicKey')}
                                        className="text-gray-400 hover:text-gray-600 transition-colors"
                                    >
                                        {copied === 'publicKey' ? '✅' : '📋'}
                                    </button>
                                </div>
                                <pre className="bg-gray-50 p-4 rounded-lg text-xs font-mono text-gray-700 overflow-auto max-h-64">
                                    {rsaPublicKeyJwk}
                                </pre>
                            </div>
                        )}

                        {/* 개인키 */}
                        {rsaPrivateKeyJwk && (
                            <div className="bg-white rounded-xl shadow-sm border border-gray-200 p-6">
                                <div className="flex items-center justify-between mb-4">
                                    <h3 className="text-lg font-medium text-gray-900">RSA 개인키</h3>
                                    <button
                                        onClick={() => copyToClipboard(rsaPrivateKeyJwk, 'privateKey')}
                                        className="text-gray-400 hover:text-gray-600 transition-colors"
                                    >
                                        {copied === 'privateKey' ? '✅' : '📋'}
                                    </button>
                                </div>
                                <pre className="bg-gray-50 p-4 rounded-lg text-xs font-mono text-gray-700 overflow-auto max-h-64">
                                    {rsaPrivateKeyJwk}
                                </pre>
                            </div>
                        )}
                    </div>
                )}

                {/* 로딩 오버레이 */}
                {isLoading && (
                    <div className="fixed inset-0 bg-black/20 flex items-center justify-center z-50">
                        <div className="bg-white rounded-xl p-6 shadow-lg">
                            <div className="flex items-center gap-3">
                                <div className="animate-spin rounded-full h-5 w-5 border-2 border-blue-600 border-t-transparent"></div>
                                <span className="text-gray-900 font-medium">처리 중...</span>
                            </div>
                        </div>
                    </div>
                )}
            </div>
        </div>
    );
};

export default SitterCryptoTest;