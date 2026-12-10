package com.adshield.mobile.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;

/**
 * Minimal RFC 1035 DNS message parser and sinkhole response builder.
 * Handles query extraction (with pointer-loop safety) and constructs NXDOMAIN or null-IP responses.
 */
public final class DnsMessage {

    public static final int TYPE_A = 1;
    public static final int TYPE_AAAA = 28;
    public static final int TYPE_HTTPS = 65;

    private static final int DNS_HEADER_SIZE = 12;
    private static final int RCODE_NOERROR = 0;
    private static final int RCODE_NXDOMAIN = 3;

    public enum BlockMode {
        /** Replies with NXDOMAIN (RCODE=3) for any query type. */
        NXDOMAIN,
        /** Replies with 0.0.0.0 (A), :: (AAAA), and empty NOERROR for HTTPS/other types. */
        NULL_IP
    }

    private final byte[] raw;
    private final int transactionId;
    private final int flags;
    private final int questionCount;
    private final String questionName;
    private final int questionType;
    private final int questionClass;
    private final int questionEndOffset;

    private DnsMessage(
            byte[] raw,
            int transactionId,
            int flags,
            int questionCount,
            String questionName,
            int questionType,
            int questionClass,
            int questionEndOffset
    ) {
        this.raw = raw;
        this.transactionId = transactionId;
        this.flags = flags;
        this.questionCount = questionCount;
        this.questionName = questionName;
        this.questionType = questionType;
        this.questionClass = questionClass;
        this.questionEndOffset = questionEndOffset;
    }

    /**
     * Parses a raw DNS query packet. Returns {@code null} if malformed or missing a question.
     */
    public static DnsMessage parseQuery(byte[] raw) {
        if (raw == null || raw.length < DNS_HEADER_SIZE + 5) {
            return null;
        }
        int txId = IpPacket.readUint16(raw, 0);
        int flags = IpPacket.readUint16(raw, 2);
        boolean isResponse = (flags & 0x8000) != 0;
        if (isResponse) {
            return null;
        }

        int qdCount = IpPacket.readUint16(raw, 4);
        if (qdCount < 1) {
            return null;
        }

        NameResult nameResult = readDomainName(raw, DNS_HEADER_SIZE);
        if (nameResult == null || nameResult.nextOffset + 4 > raw.length) {
            return null;
        }

        int qType = IpPacket.readUint16(raw, nameResult.nextOffset);
        int qClass = IpPacket.readUint16(raw, nameResult.nextOffset + 2);
        int questionEnd = nameResult.nextOffset + 4;

        return new DnsMessage(
                Arrays.copyOf(raw, raw.length),
                txId,
                flags,
                qdCount,
                nameResult.name,
                qType,
                qClass,
                questionEnd
        );
    }

    /**
     * Builds a blocked DNS response preserving the transaction ID and first question section.
     */
    public byte[] buildBlockedResponse(BlockMode mode) {
        if (mode == BlockMode.NULL_IP && (questionType == TYPE_A || questionType == TYPE_AAAA)) {
            return buildNullIpAnswerResponse();
        }
        int rcode = (mode == BlockMode.NULL_IP) ? RCODE_NOERROR : RCODE_NXDOMAIN;
        return buildHeaderOnlyResponse(rcode);
    }

    private byte[] buildHeaderOnlyResponse(int rcode) {
        byte[] out = new byte[questionEndOffset];
        System.arraycopy(raw, 0, out, 0, questionEndOffset);

        int rd = flags & 0x0100;
        // QR=1 (0x8000), RA=1 (0x0080), RD preserved, RCODE set
        int respFlags = 0x8080 | rd | (rcode & 0x0F);
        IpPacket.writeUint16(out, 2, respFlags);
        IpPacket.writeUint16(out, 4, 1); // QDCOUNT = 1
        IpPacket.writeUint16(out, 6, 0); // ANCOUNT = 0
        IpPacket.writeUint16(out, 8, 0); // NSCOUNT = 0
        IpPacket.writeUint16(out, 10, 0); // ARCOUNT = 0
        return out;
    }

    private byte[] buildNullIpAnswerResponse() {
        int rdLength = (questionType == TYPE_A) ? 4 : 16;
        // Answer RR: pointer to QNAME (2) + TYPE (2) + CLASS (2) + TTL (4) + RDLENGTH (2) + RDATA
        int answerSize = 12 + rdLength;
        byte[] out = new byte[questionEndOffset + answerSize];
        System.arraycopy(raw, 0, out, 0, questionEndOffset);

        int rd = flags & 0x0100;
        int respFlags = 0x8080 | rd | RCODE_NOERROR;
        IpPacket.writeUint16(out, 2, respFlags);
        IpPacket.writeUint16(out, 4, 1); // QDCOUNT = 1
        IpPacket.writeUint16(out, 6, 1); // ANCOUNT = 1
        IpPacket.writeUint16(out, 8, 0); // NSCOUNT = 0
        IpPacket.writeUint16(out, 10, 0); // ARCOUNT = 0

        int pos = questionEndOffset;
        // Name compression pointer to offset 12 (0xC00C)
        IpPacket.writeUint16(out, pos, 0xC00C);
        IpPacket.writeUint16(out, pos + 2, questionType);
        IpPacket.writeUint16(out, pos + 4, questionClass);
        // TTL = 60 seconds
        out[pos + 6] = 0;
        out[pos + 7] = 0;
        out[pos + 8] = 0;
        out[pos + 9] = 60;
        IpPacket.writeUint16(out, pos + 10, rdLength);
        // RDATA remains all zeros (0.0.0.0 or ::)
        return out;
    }

    private static NameResult readDomainName(byte[] buf, int startOffset) {
        StringBuilder sb = new StringBuilder();
        int offset = startOffset;
        int nextOffsetAfterName = -1;
        int jumps = 0;
        int totalLen = 0;

        while (offset < buf.length) {
            int len = buf[offset] & 0xFF;
            if (len == 0) {
                if (nextOffsetAfterName == -1) {
                    nextOffsetAfterName = offset + 1;
                }
                break;
            }

            if ((len & 0xC0) == 0xC0) {
                // DNS name compression pointer
                if (offset + 1 >= buf.length || ++jumps > 16) {
                    return null;
                }
                if (nextOffsetAfterName == -1) {
                    nextOffsetAfterName = offset + 2;
                }
                int pointer = ((len & 0x3F) << 8) | (buf[offset + 1] & 0xFF);
                if (pointer >= buf.length || pointer >= offset) {
                    return null;
                }
                offset = pointer;
                continue;
            }

            if ((len & 0xC0) != 0 || offset + 1 + len > buf.length) {
                return null;
            }

            totalLen += len + 1;
            if (totalLen > 255) {
                return null;
            }

            if (sb.length() > 0) {
                sb.append('.');
            }
            sb.append(new String(buf, offset + 1, len, StandardCharsets.US_ASCII));
            offset += 1 + len;
        }

        if (nextOffsetAfterName == -1) {
            return null;
        }
        String normalized = sb.toString().toLowerCase(Locale.ROOT);
        return new NameResult(normalized, nextOffsetAfterName);
    }

    /**
     * Helper mainly for tests and diagnostics to construct a standard A/AAAA DNS query packet.
     */
    public static byte[] createQueryPacket(int txId, String domain, int qType) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // Header
        out.write((txId >>> 8) & 0xFF);
        out.write(txId & 0xFF);
        out.write(0x01); // RD = 1
        out.write(0x00);
        out.write(0x00);
        out.write(0x01); // QDCOUNT = 1
        out.write(0x00);
        out.write(0x00); // ANCOUNT = 0
        out.write(0x00);
        out.write(0x00); // NSCOUNT = 0
        out.write(0x00);
        out.write(0x00); // ARCOUNT = 0

        String clean = domain == null ? "" : domain.trim().toLowerCase(Locale.ROOT);
        while (clean.endsWith(".")) {
            clean = clean.substring(0, clean.length() - 1);
        }
        if (!clean.isEmpty()) {
            for (String label : clean.split("\\.")) {
                byte[] labelBytes = label.getBytes(StandardCharsets.US_ASCII);
                out.write(labelBytes.length & 0x3F);
                out.write(labelBytes, 0, labelBytes.length);
            }
        }
        out.write(0x00); // root label

        // QTYPE & QCLASS (IN = 1)
        out.write((qType >>> 8) & 0xFF);
        out.write(qType & 0xFF);
        out.write(0x00);
        out.write(0x01);
        return out.toByteArray();
    }

    public int getTransactionId() {
        return transactionId;
    }

    public int getFlags() {
        return flags;
    }

    public int getQuestionCount() {
        return questionCount;
    }

    public String getQuestionName() {
        return questionName;
    }

    public int getQuestionType() {
        return questionType;
    }

    public int getQuestionClass() {
        return questionClass;
    }

    private static final class NameResult {
        final String name;
        final int nextOffset;

        NameResult(String name, int nextOffset) {
            this.name = name;
            this.nextOffset = nextOffset;
        }
    }
}
