/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Tests for the SO_USER_TAG socket option.
 */

#include <sys/param.h>
#include <sys/socket.h>

#include <netinet/in.h>

#include <errno.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

static void
get_tag(int s, char *buf, socklen_t *lenp)
{
	*lenp = SO_USER_TAG_MAXLEN + 1;
	memset(buf, 'X', *lenp);
	ATF_REQUIRE_MSG(getsockopt(s, SOL_SOCKET, SO_USER_TAG, buf, lenp) == 0,
	    "getsockopt: %s", strerror(errno));
}

static void
check_tag(int s, const char *expected)
{
	char buf[SO_USER_TAG_MAXLEN + 1];
	socklen_t len;

	get_tag(s, buf, &len);
	ATF_REQUIRE_EQ(len, strlen(expected) + 1);
	ATF_REQUIRE_STREQ(buf, expected);
}

ATF_TC_WITHOUT_HEAD(default_empty);
ATF_TC_BODY(default_empty, tc)
{
	int s;

	s = socket(PF_INET, SOCK_STREAM, 0);
	ATF_REQUIRE(s >= 0);
	check_tag(s, "");
	close(s);
}

ATF_TC_WITHOUT_HEAD(set_get);
ATF_TC_BODY(set_get, tc)
{
	const char *tag = "hello, socket";
	int s;

	s = socket(PF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE(s >= 0);

	/* With terminating NUL. */
	ATF_REQUIRE(setsockopt(s, SOL_SOCKET, SO_USER_TAG, tag,
	    strlen(tag) + 1) == 0);
	check_tag(s, tag);

	/* Without terminating NUL; replaces the old value. */
	ATF_REQUIRE(setsockopt(s, SOL_SOCKET, SO_USER_TAG, "abc", 3) == 0);
	check_tag(s, "abc");

	close(s);
}

ATF_TC_WITHOUT_HEAD(clear);
ATF_TC_BODY(clear, tc)
{
	int s;

	s = socket(PF_LOCAL, SOCK_STREAM, 0);
	ATF_REQUIRE(s >= 0);

	ATF_REQUIRE(setsockopt(s, SOL_SOCKET, SO_USER_TAG, "x", 2) == 0);
	check_tag(s, "x");
	ATF_REQUIRE(setsockopt(s, SOL_SOCKET, SO_USER_TAG, NULL, 0) == 0);
	check_tag(s, "");

	ATF_REQUIRE(setsockopt(s, SOL_SOCKET, SO_USER_TAG, "y", 2) == 0);
	ATF_REQUIRE(setsockopt(s, SOL_SOCKET, SO_USER_TAG, "", 1) == 0);
	check_tag(s, "");

	close(s);
}

ATF_TC_WITHOUT_HEAD(max_length);
ATF_TC_BODY(max_length, tc)
{
	char tag[SO_USER_TAG_MAXLEN + 2];
	int s;

	s = socket(PF_INET, SOCK_STREAM, 0);
	ATF_REQUIRE(s >= 0);

	/* Exactly SO_USER_TAG_MAXLEN characters, with and without NUL. */
	memset(tag, 'a', SO_USER_TAG_MAXLEN);
	tag[SO_USER_TAG_MAXLEN] = '\0';
	ATF_REQUIRE(setsockopt(s, SOL_SOCKET, SO_USER_TAG, tag,
	    SO_USER_TAG_MAXLEN + 1) == 0);
	check_tag(s, tag);
	ATF_REQUIRE(setsockopt(s, SOL_SOCKET, SO_USER_TAG, tag,
	    SO_USER_TAG_MAXLEN) == 0);
	check_tag(s, tag);

	/* One character too many must fail and leave the tag intact. */
	memset(tag, 'b', sizeof(tag));
	ATF_REQUIRE_ERRNO(EINVAL, setsockopt(s, SOL_SOCKET, SO_USER_TAG, tag,
	    SO_USER_TAG_MAXLEN + 1) == -1);
	ATF_REQUIRE_ERRNO(EINVAL, setsockopt(s, SOL_SOCKET, SO_USER_TAG, tag,
	    SO_USER_TAG_MAXLEN + 2) == -1);
	memset(tag, 'a', SO_USER_TAG_MAXLEN);
	tag[SO_USER_TAG_MAXLEN] = '\0';
	check_tag(s, tag);

	close(s);
}

ATF_TC_WITHOUT_HEAD(short_getsockopt);
ATF_TC_BODY(short_getsockopt, tc)
{
	char buf[4];
	socklen_t len;
	int s;

	s = socket(PF_INET, SOCK_STREAM, 0);
	ATF_REQUIRE(s >= 0);
	ATF_REQUIRE(setsockopt(s, SOL_SOCKET, SO_USER_TAG, "abcdefgh", 9) == 0);

	/* A short buffer receives a truncated copy, like other options. */
	len = sizeof(buf);
	ATF_REQUIRE(getsockopt(s, SOL_SOCKET, SO_USER_TAG, buf, &len) == 0);
	ATF_REQUIRE_EQ(len, sizeof(buf));
	ATF_REQUIRE(memcmp(buf, "abcd", 4) == 0);

	close(s);
}

ATF_TC_WITHOUT_HEAD(not_inherited);
ATF_TC_BODY(not_inherited, tc)
{
	struct sockaddr_in sin;
	socklen_t slen;
	int l, c, a;

	l = socket(PF_INET, SOCK_STREAM, 0);
	ATF_REQUIRE(l >= 0);
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ATF_REQUIRE(bind(l, (struct sockaddr *)&sin, sizeof(sin)) == 0);
	slen = sizeof(sin);
	ATF_REQUIRE(getsockname(l, (struct sockaddr *)&sin, &slen) == 0);
	ATF_REQUIRE(listen(l, 1) == 0);

	/* The tag can be set on, and read from, a listening socket. */
	ATF_REQUIRE(setsockopt(l, SOL_SOCKET, SO_USER_TAG, "listener",
	    9) == 0);
	check_tag(l, "listener");

	c = socket(PF_INET, SOCK_STREAM, 0);
	ATF_REQUIRE(c >= 0);
	ATF_REQUIRE(connect(c, (struct sockaddr *)&sin, sizeof(sin)) == 0);
	a = accept(l, NULL, NULL);
	ATF_REQUIRE(a >= 0);

	check_tag(a, "");
	check_tag(c, "");

	close(a);
	close(c);
	close(l);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, default_empty);
	ATF_TP_ADD_TC(tp, set_get);
	ATF_TP_ADD_TC(tp, clear);
	ATF_TP_ADD_TC(tp, max_length);
	ATF_TP_ADD_TC(tp, short_getsockopt);
	ATF_TP_ADD_TC(tp, not_inherited);

	return (atf_no_error());
}
