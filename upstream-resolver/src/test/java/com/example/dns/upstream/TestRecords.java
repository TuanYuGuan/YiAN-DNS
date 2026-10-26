package com.example.dns.upstream;

import org.xbill.DNS.DClass;
import org.xbill.DNS.DNSInput;
import org.xbill.DNS.DNSOutput;
import org.xbill.DNS.Flags;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.Tokenizer;
import org.xbill.DNS.Type;

import java.io.IOException;

/**
 * 测试工具：dnsjava 3.6 无公开 newQuery 工厂，用空 rdata Record 子类承载 Question 段。
 */
final class TestRecords {

    private TestRecords() {
    }

    static Record question(Name name, int type) {
        return new EmptyRecord(name, type);
    }

    static Message query(String qname, int type) {
        Message message = new Message();
        message.getHeader().setFlag(Flags.RD);
        message.addRecord(question(Name.fromConstantString(qname + "."), type),
                Section.QUESTION);
        return message;
    }

    static byte[] queryWire(String qname) throws IOException {
        return query(qname, Type.A).toWire();
    }

    static final class EmptyRecord extends Record {

        EmptyRecord(Name name, int type) {
            super(name, type, DClass.IN, 0);
        }

        @Override
        protected void rrFromWire(DNSInput in) {
        }

        @Override
        protected String rrToString() {
            return "";
        }

        @Override
        protected void rdataFromString(Tokenizer t, Name origin) {
        }

        @Override
        protected void rrToWire(DNSOutput out, org.xbill.DNS.Compression c, boolean canonical) {
        }
    }
}