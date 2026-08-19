/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'
import net from 'node:net'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIPv4 (ip: string): boolean {
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some(isNaN)) {
    return true
  }
  const [p0, p1, p2, p3] = parts
  if (p0 === 127) return true
  if (p0 === 10) return true
  if (p0 === 172 && p1 >= 16 && p1 <= 31) return true
  if (p0 === 192 && p1 === 168) return true
  if (p0 === 169 && p1 === 254) return true
  if (p0 === 0) return true
  if (p0 === 100 && p1 >= 64 && p1 <= 127) return true
  if (p0 >= 224) return true
  return false
}

function isPrivateIPv6 (ip: string): boolean {
  const cleanIp = ip.toLowerCase().trim()
  if (cleanIp === '::1' || cleanIp === '::') return true
  if (cleanIp.startsWith('::ffff:')) {
    const ipv4Part = cleanIp.substring(7)
    if (net.isIP(ipv4Part) === 4) {
      return isPrivateIPv4(ipv4Part)
    }
  }
  if (cleanIp.startsWith('fc') || cleanIp.startsWith('fd')) return true
  if (/^fe[89ab]/i.test(cleanIp)) return true
  if (cleanIp.startsWith('ff')) return true
  return false
}

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsed = new URL(urlStr)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false
    }
    const hostname = parsed.hostname.toLowerCase()
    if (!hostname) return false
    if (hostname === 'localhost') return false

    let ips: string[] = []
    if (net.isIP(hostname)) {
      ips.push(hostname)
    } else {
      try {
        const lookupResults = await dns.promises.lookup(hostname, { all: true })
        ips = lookupResults.map(r => r.address)
      } catch {
        return false
      }
    }

    for (const ip of ips) {
      if (net.isIP(ip) === 4) {
        if (isPrivateIPv4(ip)) return false
      } else if (net.isIP(ip) === 6) {
        if (isPrivateIPv6(ip)) return false
      } else {
        return false
      }
    }
    return true
  } catch {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          if (!(await isSafeUrl(url))) {
            throw new Error('Rejected fetching unsafe or invalid URL to prevent SSRF')
          }
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
