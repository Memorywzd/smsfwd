#pragma once

#include <string_view>

#include "core/types.hpp"

namespace smsfwd {

class Notifier {
public:
    virtual ~Notifier() = default;
    virtual const char* name() const = 0;
    virtual bool enabled() const = 0;
    virtual SendOutcome send(std::string_view text) = 0;
};

}  // namespace smsfwd
