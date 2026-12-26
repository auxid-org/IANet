// IANet: Cross-Platform Networking Library for C++
//
// Copyright (C) 2026 I-A-S (ias@iasoft.dev)
// Copyright (C) 2026 IASoft (PVT) LTD (contact@iasoft.dev)
//
// This source code is licensed under the Apache License, Version 2.0.
// A copy of this license is included in the LICENSE file at the root of this project,
// and is also available at <https://www.apache.org/licenses/LICENSE-2.0>.

// Addresses as text. No call of the system, and all of it Strict.

module;

#include <array>

#include <auxid/macros.hpp>

module ianet.net;

namespace ianet
{
  namespace
  {
    auto wrong(StringView text) -> Error
    {
      return Error::with_status(Status::ParseError, String::format("'{}' is no IP address", text.substr(0, 100)));
    }

    auto is_digit(char c) -> bool
    {
      return c >= '0' && c <= '9';
    }

    // Four numbers from 0 to 255. None has a 0 in front, because some programs read those as octal.
    auto parse_v4(StringView text) -> Option<std::array<u8, 4>>
    {
      AU_EXAMPLE(parse_v4("192.168.1.10").has_value());
      AU_EXAMPLE(!parse_v4("192.168.1").has_value());
      AU_EXAMPLE(!parse_v4("192.168.1.256").has_value());
      AU_EXAMPLE(!parse_v4("192.168.01.1").has_value());
      AU_EXAMPLE(!parse_v4("1.2.3.4.").has_value());
      std::array<u8, 4> out{};
      usize at = 0;
      for (usize i = 0; i < out.size(); ++i)
      {
        if (i > 0)
        {
          if (at >= text.size() || text[at] != '.')
            return {};
          ++at;
        }
        u32 value = 0;
        usize digits = 0;
        while (at < text.size() && is_digit(text[at]) && digits < 3)
        {
          value = value * 10 + static_cast<u32>(text[at] - '0');
          ++at;
          ++digits;
        }
        if (digits == 0 || value > 255 || (digits > 1 && text[at - digits] == '0'))
          return {};
        out[i] = static_cast<u8>(value);
      }
      if (at != text.size())
        return {};
      return out;
    }

    auto hex_value(char c) -> i32
    {
      AU_EXAMPLE(hex_value('7') == 7);
      AU_EXAMPLE(hex_value('f') == 15);
      AU_EXAMPLE(hex_value('F') == 15);
      AU_EXAMPLE(hex_value('g') == -1);
      if (is_digit(c))
        return c - '0';
      if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
      if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
      return -1;
    }

    // Up to eight groups of 16 bits. One "::" stands for as many groups of 0 as are missing.
    auto parse_v6(StringView text) -> Option<std::array<u8, 16>>
    {
      AU_EXAMPLE(parse_v6("::").has_value());
      AU_EXAMPLE(parse_v6("2001:db8::1").has_value());
      AU_EXAMPLE(parse_v6("::ffff:1.2.3.4").has_value());
      AU_EXAMPLE(!parse_v6("1:2:3:4:5:6:7").has_value());
      AU_EXAMPLE(!parse_v6("1::2::3").has_value());
      AU_EXAMPLE(!parse_v6(":1:2:3:4:5:6:7").has_value());
      std::array<u8, 16> out{};
      usize size = 0;
      Option<usize> gap;
      usize at = 0;
      if (text.size() >= 2 && text[0] == ':' && text[1] == ':')
      {
        gap = usize{0};
        at = 2;
      }
      while (at < text.size())
      {
        if (size + 2 > out.size())
          return {};
        usize end = at;
        u32 value = 0;
        while (end < text.size() && end - at < 4 && hex_value(text[end]) >= 0)
        {
          value = value * 16 + static_cast<u32>(hex_value(text[end]));
          ++end;
        }
        if (end == at)
          return {};
        if (end < text.size() && text[end] == '.')
        {
          // The last 32 bits can be written as an address of IPv4.
          const auto last = parse_v4(text.substr(at));
          if (!last.has_value() || size + last->size() > out.size())
            return {};
          for (const u8 byte : *last)
          {
            out[size] = byte;
            ++size;
          }
          at = text.size();
          break;
        }
        out[size] = static_cast<u8>(value >> 8);
        out[size + 1] = static_cast<u8>(value & 0xFF);
        size += 2;
        at = end;
        if (at == text.size())
          break;
        if (text[at] != ':')
          return {};
        ++at;
        if (at < text.size() && text[at] == ':')
        {
          if (gap.has_value())
            return {};
          gap = size;
          ++at;
        }
        else if (at == text.size())
          return {}; // A single ':' at the end.
      }
      if (!gap.has_value())
        return size == out.size() ? Option<std::array<u8, 16>>(out) : Option<std::array<u8, 16>>();
      if (size == out.size())
        return {}; // "::" stands for at least one group.
      const usize after = size - *gap;
      std::array<u8, 16> spread{};
      for (usize i = 0; i < *gap; ++i)
        spread[i] = out[i];
      for (usize i = 0; i < after; ++i)
        spread[spread.size() - after + i] = out[*gap + i];
      return spread;
    }

    auto group(const std::array<u8, 16> &bytes, usize i) -> u32
    {
      return (static_cast<u32>(bytes[i * 2]) << 8) | bytes[i * 2 + 1];
    }

    auto v6_to_string(const std::array<u8, 16> &bytes) -> String
    {
      constexpr usize GROUPS = 8;
      // The first of the longest runs of at least two zeros becomes "::".
      usize best_start = GROUPS;
      usize best_size = 1;
      for (usize i = 0; i < GROUPS; ++i)
      {
        usize size = 0;
        while (i + size < GROUPS && group(bytes, i + size) == 0)
          ++size;
        if (size > best_size)
        {
          best_start = i;
          best_size = size;
        }
      }
      // Addresses of IPv4 in IPv6 keep their usual look.
      const bool has_v4 = best_start == 0 && best_size == 5 && group(bytes, 5) == 0xFFFF;
      const usize groups = has_v4 ? 6 : GROUPS;
      String out;
      for (usize i = 0; i < groups; ++i)
      {
        if (i == best_start)
        {
          out += "::";
          i += best_size - 1;
          continue;
        }
        if (i > 0 && i != best_start + best_size)
          out += ":";
        out += String::format("{:x}", group(bytes, i));
      }
      if (has_v4)
        out += String::format(":{}.{}.{}.{}", bytes[12], bytes[13], bytes[14], bytes[15]);
      return out;
    }
  } // namespace

  auto IpAddress::any(AddressFamily family) -> IpAddress
  {
    IpAddress out;
    out.family = family;
    return out;
  }

  auto IpAddress::loopback(AddressFamily family) -> IpAddress
  {
    IpAddress out;
    out.family = family;
    if (family == AddressFamily::V4)
    {
      out.bytes[0] = 127;
      out.bytes[3] = 1;
    }
    else
    {
      out.bytes[15] = 1;
    }
    return out;
  }

  auto IpAddress::parse(StringView text) -> Result<IpAddress>
  {
    IpAddress out;
    if (const auto v4 = parse_v4(text))
    {
      for (usize i = 0; i < v4->size(); ++i)
        out.bytes[i] = (*v4)[i];
      return out;
    }
    StringView address = text;
    if (const usize percent = text.find('%'); percent != StringView::npos)
    {
      const auto scope = parse_int<u32>(text.substr(percent + 1));
      if (scope.is_err() || *scope == 0 || !is_digit(text[percent + 1]))
        return fail(wrong(text));
      out.scope_id = *scope;
      address = text.substr(0, percent);
    }
    const auto v6 = parse_v6(address);
    if (!v6.has_value())
      return fail(wrong(text));
    out.family = AddressFamily::V6;
    out.bytes = *v6;
    return out;
  }

  auto IpAddress::to_string() const -> String
  {
    if (family == AddressFamily::V4)
      return String::format("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]);
    String out = v6_to_string(bytes);
    if (scope_id != 0)
      out += String::format("%{}", scope_id);
    return out;
  }

  auto IpAddress::is_loopback() const -> bool
  {
    if (family == AddressFamily::V4)
      return bytes[0] == 127;
    // ::1, or an address of IPv4 in IPv6.
    if (bytes == loopback(AddressFamily::V6).bytes)
      return true;
    for (usize i = 0; i < 10; ++i)
    {
      if (bytes[i] != 0)
        return false;
    }
    return group(bytes, 5) == 0xFFFF && bytes[12] == 127;
  }

  auto Endpoint::parse(StringView text) -> Result<Endpoint>
  {
    const auto refuse = [text] {
      return fail(Status::ParseError, "'{}' is no address with a port, such as 127.0.0.1:80 or [::1]:80",
                  text.substr(0, 100));
    };
    const usize colon = text.find_last_of(":");
    if (colon == StringView::npos || colon == 0)
      return refuse();
    const StringView digits = text.substr(colon + 1);
    const auto port = parse_int<u16>(digits);
    if (port.is_err() || !is_digit(digits[0]) || (digits.size() > 1 && digits[0] == '0'))
      return refuse();

    StringView host = text.substr(0, colon);
    const bool has_brackets = host.size() > 2 && host[0] == '[' && host[host.size() - 1] == ']';
    if (has_brackets)
      host = host.substr(1, host.size() - 2);
    const auto address = IpAddress::parse(host);
    if (address.is_err() || has_brackets != (address->family == AddressFamily::V6))
      return refuse();
    return Endpoint{*address, *port};
  }

  auto Endpoint::to_string() const -> String
  {
    return address.family == AddressFamily::V4 ? String::format("{}:{}", address.to_string(), port)
                                               : String::format("[{}]:{}", address.to_string(), port);
  }
} // namespace ianet
